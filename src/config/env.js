const DEFAULT_PORT = 3000;

function parseBoolean(value, defaultValue = false) {
  if (value === undefined || value === null || value === "") {
    return defaultValue;
  }
  const normalized = String(value).trim().toLowerCase();
  if (["true", "1", "yes", "on"].includes(normalized)) return true;
  if (["false", "0", "no", "off"].includes(normalized)) return false;
  throw new Error(`Invalid boolean value: "${value}"`);
}

function parsePositiveInt(name, value, defaultValue) {
  if (value === undefined || value === null || value === "") {
    return defaultValue;
  }
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed < 1) {
    throw new Error(`${name} must be a positive integer, got "${value}"`);
  }
  return parsed;
}

function parseNonNegativeInt(name, value, defaultValue) {
  if (value === undefined || value === null || value === "") {
    return defaultValue;
  }
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed < 0) {
    throw new Error(`${name} must be a non-negative integer, got "${value}"`);
  }
  return parsed;
}

function parseTrustProxy(value) {
  if (value === undefined || value === null || value === "") {
    return false;
  }
  const raw = String(value).trim();
  const lower = raw.toLowerCase();

  if (lower === "false" || lower === "0") return false;
  if (lower === "true") {
    throw new Error(
      'TRUST_PROXY="true" is unsafe because clients can spoof X-Forwarded-For. ' +
      "Use a hop count (e.g. 1) or explicit proxy IPs/CIDRs (e.g. loopback, 10.0.0.0/8)."
    );
  }
  if (/^\d+$/.test(raw)) {
    return Number(raw);
  }
  return raw.split(",").map((entry) => entry.trim()).filter(Boolean);
}

function parseCorsOrigins(value) {
  if (!value || !String(value).trim()) return [];
  return String(value)
    .split(",")
    .map((origin) => origin.trim())
    .filter(Boolean);
}

function loadConfig(env = process.env) {
  const nodeEnv = (env.NODE_ENV || "development").trim();
  const allowedEnvs = new Set(["development", "test", "production", "staging"]);
  if (!allowedEnvs.has(nodeEnv)) {
    throw new Error(`Invalid NODE_ENV: "${nodeEnv}"`);
  }

  const redisUrl = (env.REDIS_URL || "").trim();
  if (!redisUrl) {
    throw new Error("REDIS_URL is required");
  }
  try {
    const parsedUrl = new URL(redisUrl);
    if (!["redis:", "rediss:"].includes(parsedUrl.protocol)) {
      throw new Error(`Unsupported REDIS_URL protocol: "${parsedUrl.protocol}"`);
    }
  } catch (err) {
    throw new Error(`Invalid REDIS_URL ("${redisUrl}"): ${err.message}`);
  }

  const failMode = (env.RATE_LIMIT_FAIL_MODE || "closed").trim().toLowerCase();
  if (!["closed", "open"].includes(failMode)) {
    throw new Error(`RATE_LIMIT_FAIL_MODE must be "closed" or "open", got "${failMode}"`);
  }

  const defaultAlgorithm = (env.RATE_LIMIT_DEFAULT_ALGORITHM || "fixed-window")
    .trim()
    .toLowerCase();
  if (!["fixed-window", "sliding-window", "token-bucket"].includes(defaultAlgorithm)) {
    throw new Error(
      `RATE_LIMIT_DEFAULT_ALGORITHM must be "fixed-window", "sliding-window", or "token-bucket", got "${defaultAlgorithm}"`
    );
  }

  const logLevel = (env.LOG_LEVEL || (nodeEnv === "test" ? "error" : "info"))
    .trim()
    .toLowerCase();
  if (!["debug", "info", "warn", "error", "silent"].includes(logLevel)) {
    throw new Error(`Invalid LOG_LEVEL: "${logLevel}"`);
  }

  const databaseUrl = (env.DATABASE_URL || env.POSTGRES_URL || "").trim() || null;
  if (databaseUrl) {
    const parsedDbUrl = new URL(databaseUrl);
    if (!["postgres:", "postgresql:"].includes(parsedDbUrl.protocol)) {
      throw new Error(`Unsupported DATABASE_URL protocol: "${parsedDbUrl.protocol}"`);
    }
  }

  const adminApiKey = (env.ADMIN_API_KEY || "").trim() || null;
  if (adminApiKey && adminApiKey.length < 16) {
    throw new Error("ADMIN_API_KEY must be at least 16 characters long");
  }

  const apiKeyPepper = (env.API_KEY_PEPPER || "").trim() || null;
  if (nodeEnv === "production" && adminApiKey && !apiKeyPepper) {
    throw new Error("API_KEY_PEPPER is required in production when ADMIN_API_KEY is configured");
  }

  return Object.freeze({
    nodeEnv,
    isProduction: nodeEnv === "production",
    port: parsePositiveInt("PORT", env.PORT, DEFAULT_PORT),
    host: (env.HOST || "0.0.0.0").trim(),
    trustProxy: parseTrustProxy(env.TRUST_PROXY),
    logLevel,
    corsOrigins: parseCorsOrigins(env.CORS_ORIGINS),
    redis: Object.freeze({
      url: redisUrl,
      connectTimeoutMs: parsePositiveInt("REDIS_CONNECT_TIMEOUT_MS", env.REDIS_CONNECT_TIMEOUT_MS, 5000),
      commandTimeoutMs: parsePositiveInt("REDIS_COMMAND_TIMEOUT_MS", env.REDIS_COMMAND_TIMEOUT_MS, 2000),
      maxReconnectDelayMs: parsePositiveInt("REDIS_MAX_RECONNECT_DELAY_MS", env.REDIS_MAX_RECONNECT_DELAY_MS, 5000),
      maxReconnectRetries: parseNonNegativeInt("REDIS_MAX_RECONNECT_RETRIES", env.REDIS_MAX_RECONNECT_RETRIES, 10),
      keyPrefix: (env.RATE_LIMIT_KEY_PREFIX || "ratelimit").trim().replace(/:+$/, "")
    }),
    rateLimit: Object.freeze({
      defaultAlgorithm,
      defaultLimit: parsePositiveInt("RATE_LIMIT_DEFAULT_LIMIT", env.RATE_LIMIT_DEFAULT_LIMIT, 5),
      defaultWindowSeconds: parsePositiveInt(
        "RATE_LIMIT_DEFAULT_WINDOW_SECONDS",
        env.RATE_LIMIT_DEFAULT_WINDOW_SECONDS,
        60
      ),
      failMode,
      requireApiKey: parseBoolean(env.REQUIRE_API_KEY, false)
    }),
    databaseUrl,
    autoMigrate: parseBoolean(env.AUTO_MIGRATE, false),
    adminApiKey,
    apiKeyPepper,
    metricsAuthToken: (env.METRICS_AUTH_TOKEN || "").trim() || null,
    policyCacheTtlMs: parseNonNegativeInt("POLICY_CACHE_TTL_MS", env.POLICY_CACHE_TTL_MS, 30000),
    server: Object.freeze({
      requestTimeoutMs: parsePositiveInt("SERVER_REQUEST_TIMEOUT_MS", env.SERVER_REQUEST_TIMEOUT_MS, 15000),
      headersTimeoutMs: parsePositiveInt("SERVER_HEADERS_TIMEOUT_MS", env.SERVER_HEADERS_TIMEOUT_MS, 16000),
      keepAliveTimeoutMs: parsePositiveInt("SERVER_KEEP_ALIVE_TIMEOUT_MS", env.SERVER_KEEP_ALIVE_TIMEOUT_MS, 5000),
      shutdownTimeoutMs: parsePositiveInt("SHUTDOWN_TIMEOUT_MS", env.SHUTDOWN_TIMEOUT_MS, 10000),
      jsonBodyLimit: (env.JSON_BODY_LIMIT || "64kb").trim()
    })
  });
}

module.exports = {
  loadConfig,
  parseTrustProxy,
  parseBoolean
};
