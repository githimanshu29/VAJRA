import { createLogger, loadEnv } from '@vajra/config';
import { createApp, SERVICE_NAME, SERVICE_VERSION } from './app.js';

const env = loadEnv();
const logger = createLogger({
  level: env.LOG_LEVEL,
  service: SERVICE_NAME,
});

const app = createApp({
  logger,
  bodyLimit: env.REQUEST_BODY_LIMIT,
});

const server = app.listen(env.PORT, env.HOST, () => {
  logger.info(
    {
      host: env.HOST,
      port: env.PORT,
      nodeEnv: env.NODE_ENV,
      version: SERVICE_VERSION,
    },
    'vajra_sentinel_started',
  );
});

function shutdown(signal: string): void {
  logger.info({ signal }, 'vajra_sentinel_shutting_down');
  server.close((err) => {
    if (err !== undefined) {
      logger.error({ errorName: err.name }, 'vajra_sentinel_shutdown_error');
      process.exitCode = 1;
      return;
    }
    logger.info({ signal }, 'vajra_sentinel_stopped');
  });
}

process.on('SIGINT', () => {
  shutdown('SIGINT');
});
process.on('SIGTERM', () => {
  shutdown('SIGTERM');
});
