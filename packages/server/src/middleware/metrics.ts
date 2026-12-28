export class MetricsRegistry {
  private readonly counters = new Map<string, number>();
  private readonly startedAt = Date.now();

  inc(name: string, labels: Record<string, string> = {}, by = 1): void {
    const labelStr = Object.entries(labels)
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([k, v]) => `${k}="${v.replace(/"/g, '\\"')}"`)
      .join(',');
    const key = labelStr ? `${name}{${labelStr}}` : name;
    this.counters.set(key, (this.counters.get(key) ?? 0) + by);
  }

  renderPrometheus(instanceId: string): string {
    const lines: string[] = [
      '# HELP nsid_process_uptime_seconds Process uptime in seconds',
      '# TYPE nsid_process_uptime_seconds gauge',
      `nsid_process_uptime_seconds{instance="${instanceId}"} ${((Date.now() - this.startedAt) / 1000).toFixed(2)}`,
      '# HELP nsid_process_memory_rss_bytes Resident set size in bytes',
      '# TYPE nsid_process_memory_rss_bytes gauge',
      `nsid_process_memory_rss_bytes{instance="${instanceId}"} ${process.memoryUsage().rss}`,
    ];

    const grouped = new Map<string, string[]>();
    for (const [key, val] of this.counters.entries()) {
      const metricName = key.split('{')[0];
      const arr = grouped.get(metricName) ?? [];
      arr.push(`${key} ${val}`);
      grouped.set(metricName, arr);
    }

    for (const [metricName, entries] of grouped.entries()) {
      lines.push(`# TYPE ${metricName} counter`);
      lines.push(...entries);
    }

    return `${lines.join('\n')}\n`;
  }
}
