import { loadConfig } from './config/env.js';
import { buildApp } from './app.js';

async function main() {
  const config = loadConfig();
  const { app, closeAll } = await buildApp(config);

  const shutdown = async (signal: string) => {
    app.log.info({ signal }, 'Graceful shutdown initiated');
    try {
      await closeAll();
      process.exit(0);
    } catch (err) {
      app.log.error({ err }, 'Error during shutdown');
      process.exit(1);
    }
  };

  process.on('SIGTERM', () => void shutdown('SIGTERM'));
  process.on('SIGINT', () => void shutdown('SIGINT'));

  await app.listen({ port: config.port, host: config.host });
  app.log.info(
    {
      provider: config.providerName,
      issuer: config.issuerUrl,
      instance: config.instanceId,
      db: config.dbDriver,
      cache: config.cacheDriver,
    },
    `${config.providerName} OIDC Provider listening on http://${config.host}:${config.port}`
  );
}

main().catch((err) => {
  console.error('Fatal startup error:', err);
  process.exit(1);
});
