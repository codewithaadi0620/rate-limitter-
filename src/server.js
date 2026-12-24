require("dotenv").config();

const { loadConfig } = require("./config/env");
const { createLogger } = require("./utils/logger");
const { createMetricsRegistry } = require("./utils/metrics");
const { createRedisClient, closeRedisClient } = require("./config/redis");
const { createPostgresPool, closePostgresPool } = require("./config/database");
const { runMigrations } = require("./config/migrate");
const {
  createInMemoryPolicyStore,
  createPostgresPolicyStore
} = require("./repositories/policyStore");
const { createApp } = require("./app");

async function startServer() {
  const config = loadConfig(process.env);
  const logger = createLogger({ level: config.logLevel });
  const metrics = createMetricsRegistry();

  const redisClient = createRedisClient({
    redisConfig: config.redis,
    logger,
    metrics
  });

  const pgPool = createPostgresPool({
    databaseUrl: config.databaseUrl,
    logger
  });

  const policyStore = pgPool
    ? createPostgresPolicyStore({
        pool: pgPool,
        apiKeyPepper: config.apiKeyPepper,
        cacheTtlMs: config.policyCacheTtlMs
      })
    : createInMemoryPolicyStore({
        apiKeyPepper: config.apiKeyPepper,
        defaultPolicy: config.rateLimit,
        cacheTtlMs: config.policyCacheTtlMs
      });

  const app = createApp({ redisClient, policyStore, config, logger, metrics });

  let server;
  let shuttingDown = false;

  async function shutdown(signal, exitCode = 0) {
    if (shuttingDown) return;
    shuttingDown = true;

    logger.info("Graceful shutdown initiated", { signal });

    const forceTimer = setTimeout(() => {
      logger.error("Forced shutdown after timeout", {
        timeoutMs: config.server.shutdownTimeoutMs
      });
      process.exit(1);
    }, config.server.shutdownTimeoutMs);
    if (typeof forceTimer.unref === "function") forceTimer.unref();

    try {
      if (server) {
        await new Promise((resolve) => server.close(resolve));
        logger.info("HTTP server closed");
      }
      await closeRedisClient(redisClient, logger);
      await closePostgresPool(pgPool, logger);
      clearTimeout(forceTimer);
      logger.info("Shutdown complete");
      process.exit(exitCode);
    } catch (error) {
      logger.error("Error during shutdown", { error });
      clearTimeout(forceTimer);
      process.exit(1);
    }
  }

  process.on("SIGTERM", () => shutdown("SIGTERM", 0));
  process.on("SIGINT", () => shutdown("SIGINT", 0));
  process.on("unhandledRejection", (reason) => {
    logger.error("Unhandled promise rejection", { error: reason });
    shutdown("unhandledRejection", 1);
  });
  process.on("uncaughtException", (error) => {
    logger.error("Uncaught exception", { error });
    shutdown("uncaughtException", 1);
  });

  try {
    await redisClient.connect();
    logger.info("Redis connected successfully");

    if (pgPool) {
      await policyStore.ping();
      logger.info("PostgreSQL connected successfully");
      if (config.autoMigrate) {
        const migrationResult = await runMigrations({ pool: pgPool, logger });
        logger.info("Database migrations verified", migrationResult);
      }
    } else {
      logger.info("Running with in-memory policy store (set DATABASE_URL for PostgreSQL)");
    }

    server = app.listen(config.port, config.host, () => {
      logger.info("RateGuard server started", {
        host: config.host,
        port: config.port,
        env: config.nodeEnv,
        algorithm: config.rateLimit.defaultAlgorithm,
        failMode: config.rateLimit.failMode,
        policyBackend: policyStore.backend,
        trustProxy: config.trustProxy
      });
    });

    server.requestTimeout = config.server.requestTimeoutMs;
    server.headersTimeout = config.server.headersTimeoutMs;
    server.keepAliveTimeout = config.server.keepAliveTimeoutMs;
  } catch (error) {
    logger.error("Server startup failed", { error });
    await closeRedisClient(redisClient, logger);
    await closePostgresPool(pgPool, logger);
    process.exit(1);
  }
}

startServer();
