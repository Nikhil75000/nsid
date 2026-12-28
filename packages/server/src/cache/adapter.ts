import { Redis } from 'ioredis';
import type { AppConfig } from '../config/env.js';

export interface RateLimitResult {
  allowed: boolean;
  limit: number;
  remaining: number;
  resetAt: number; // Unix epoch seconds
}

export interface CacheAdapter {
  readonly driver: 'memory' | 'redis';
  slidingWindowRateLimit(key: string, limit: number, windowSec: number): Promise<RateLimitResult>;
  get(key: string): Promise<string | null>;
  set(key: string, value: string, ttlSec: number): Promise<void>;
  del(key: string): Promise<void>;
  ping(): Promise<boolean>;
  close(): Promise<void>;
}

/**
 * In-memory exact sliding window rate limiter & ephemeral KV store
 * for single-node / zero-config local deployments.
 */
export class MemoryCacheAdapter implements CacheAdapter {
  public readonly driver = 'memory' as const;
  private readonly windows = new Map<string, number[]>();
  private readonly kv = new Map<string, { value: string; expiresAt: number }>();
  private readonly cleanupTimer: NodeJS.Timeout;

  constructor() {
    this.cleanupTimer = setInterval(() => this.prune(), 60_000);
    this.cleanupTimer.unref();
  }

  private prune(): void {
    const now = Date.now();
    for (const [key, item] of this.kv.entries()) {
      if (item.expiresAt <= now) {
        this.kv.delete(key);
      }
    }
    // Cap memory usage under adversarial unique-IP floods
    if (this.windows.size > 50_000) {
      this.windows.clear();
    }
  }

  async slidingWindowRateLimit(
    key: string,
    limit: number,
    windowSec: number
  ): Promise<RateLimitResult> {
    const now = Date.now();
    const windowMs = windowSec * 1000;
    const cutoff = now - windowMs;

    const timestamps = (this.windows.get(key) ?? []).filter((ts) => ts > cutoff);

    if (timestamps.length >= limit) {
      const oldest = timestamps[0] ?? now;
      this.windows.set(key, timestamps);
      return {
        allowed: false,
        limit,
        remaining: 0,
        resetAt: Math.ceil((oldest + windowMs) / 1000),
      };
    }

    timestamps.push(now);
    this.windows.set(key, timestamps);
    const oldest = timestamps[0] ?? now;
    return {
      allowed: true,
      limit,
      remaining: Math.max(0, limit - timestamps.length),
      resetAt: Math.ceil((oldest + windowMs) / 1000),
    };
  }

  async get(key: string): Promise<string | null> {
    const item = this.kv.get(key);
    if (!item) return null;
    if (item.expiresAt <= Date.now()) {
      this.kv.delete(key);
      return null;
    }
    return item.value;
  }

  async set(key: string, value: string, ttlSec: number): Promise<void> {
    this.kv.set(key, { value, expiresAt: Date.now() + ttlSec * 1000 });
  }

  async del(key: string): Promise<void> {
    this.kv.delete(key);
  }

  async ping(): Promise<boolean> {
    return true;
  }

  async close(): Promise<void> {
    clearInterval(this.cleanupTimer);
    this.windows.clear();
    this.kv.clear();
  }
}

// Atomic Redis Lua script for exact distributed sliding-window rate limiting across load-balanced nodes
const SLIDING_WINDOW_LUA = `
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]

redis.call('ZREMRANGEBYSCORE', key, '-inf', now - window_ms)
local count = redis.call('ZCARD', key)

if count >= limit then
  local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
  local reset_ms = now + window_ms
  if oldest and oldest[2] then
    reset_ms = tonumber(oldest[2]) + window_ms
  end
  return {0, 0, reset_ms}
end

redis.call('ZADD', key, now, member)
redis.call('PEXPIRE', key, window_ms + 1000)
local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
local reset_ms = now + window_ms
if oldest and oldest[2] then
  reset_ms = tonumber(oldest[2]) + window_ms
end
return {1, limit - count - 1, reset_ms}
`;

export class RedisCacheAdapter implements CacheAdapter {
  public readonly driver = 'redis' as const;
  private readonly redis: Redis;

  constructor(redisUrl: string) {
    this.redis = new Redis(redisUrl, {
      maxRetriesPerRequest: 3,
      enableReadyCheck: true,
    });
  }

  async slidingWindowRateLimit(
    key: string,
    limit: number,
    windowSec: number
  ): Promise<RateLimitResult> {
    const now = Date.now();
    const windowMs = windowSec * 1000;
    const member = `${now}-${Math.random().toString(36).slice(2, 10)}`;
    const result = (await this.redis.eval(
      SLIDING_WINDOW_LUA,
      1,
      `nsid:rl:${key}`,
      String(now),
      String(windowMs),
      String(limit),
      member
    )) as [number, number, number];

    return {
      allowed: result[0] === 1,
      limit,
      remaining: Math.max(0, Number(result[1])),
      resetAt: Math.ceil(Number(result[2]) / 1000),
    };
  }

  async get(key: string): Promise<string | null> {
    return this.redis.get(`nsid:kv:${key}`);
  }

  async set(key: string, value: string, ttlSec: number): Promise<void> {
    await this.redis.set(`nsid:kv:${key}`, value, 'EX', ttlSec);
  }

  async del(key: string): Promise<void> {
    await this.redis.del(`nsid:kv:${key}`);
  }

  async ping(): Promise<boolean> {
    try {
      return (await this.redis.ping()) === 'PONG';
    } catch {
      return false;
    }
  }

  async close(): Promise<void> {
    await this.redis.quit();
  }
}

export function createCacheAdapter(config: AppConfig): CacheAdapter {
  if (config.cacheDriver === 'redis') {
    if (!config.redisUrl) {
      throw new Error('REDIS_URL is required when CACHE_DRIVER=redis');
    }
    return new RedisCacheAdapter(config.redisUrl);
  }
  return new MemoryCacheAdapter();
}
