const redis = require("redis");

function withTimeout(promise, timeoutMs, operation = "redis_command") {
  if (!timeoutMs || timeoutMs <= 0) return promise;

  let timer;
  const timeoutPromise = new Promise((_, reject) => {
    timer = setTimeout(() => {
      const err = new Error(`Redis operation "${operation}" timed out after ${timeoutMs}ms`);
      err.code = "REDIS_TIMEOUT";
      reject(err);
    }, timeoutMs);
  });

  return Promise.race([promise, timeoutPromise]).finally(() => {
    clearTimeout(timer);
  });
}

function createRedisClient({ redisConfig, logger, metrics } = {}) {
  const url = redisConfig?.url || process.env.REDIS_URL;
  const connectTimeoutMs = redisConfig?.connectTimeoutMs ?? 5000;
  const maxReconnectDelayMs = redisConfig?.maxReconnectDelayMs ?? 5000;
  const maxReconnectRetries = redisConfig?.maxReconnectRetries ?? 10;

  const client = redis.createClient({
    url,
    // Fail fast instead of queuing commands in memory during a Redis outage.
    disableOfflineQueue: true,
    socket: {
      connectTimeout: connectTimeoutMs,
      keepAlive: true,
      reconnectStrategy(retries) {
        if (retries > maxReconnectRetries) {
          logger?.error("Redis max reconnect attempts exhausted", { retries });
          return new Error("Redis max reconnect attempts exhausted");
        }
        const baseDelay = Math.min(100 * 2 ** retries, maxReconnectDelayMs);
        const jitter = Math.floor(Math.random() * 100);
        return baseDelay + jitter;
      }
    }
  });

  client.on("connect", () => {
    logger?.info("Redis TCP connection established");
  });

  client.on("ready", () => {
    metrics?.setRedisUp(true);
    logger?.info("Redis client ready");
  });

  client.on("reconnecting", () => {
    metrics?.setRedisUp(false);
    logger?.warn("Redis client reconnecting");
  });

  client.on("end", () => {
    metrics?.setRedisUp(false);
    logger?.info("Redis connection closed");
  });

  client.on("error", (error) => {
    metrics?.setRedisUp(false);
    metrics?.recordRedisError("client");
    logger?.error("Redis Client Error", { error });
  });

  return client;
}

async function closeRedisClient(client, logger) {
  if (!client) return;
  try {
    if (client.isOpen) {
      await withTimeout(client.quit(), 3000, "quit");
    }
  } catch (error) {
    logger?.warn("Graceful Redis quit failed, forcing disconnect", { error });
    if (typeof client.destroy === "function") {
      client.destroy();
    } else if (typeof client.disconnect === "function") {
      await client.disconnect().catch(() => {});
    }
  }
}

module.exports = {
  createRedisClient,
  closeRedisClient,
  withTimeout
};
