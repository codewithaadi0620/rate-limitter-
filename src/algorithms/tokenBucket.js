const { withTimeout } = require("../config/redis");

// Atomic Token Bucket using Redis server TIME:
// Allows controlled bursts up to capacity and refills smoothly over time.
const TOKEN_BUCKET_SCRIPT = `
  if redis.replicate_commands then
    redis.replicate_commands()
  end

  local t = redis.call("TIME")
  local nowMs = (tonumber(t[1]) * 1000) + math.floor(tonumber(t[2]) / 1000)

  local capacity = tonumber(ARGV[1])
  local refillRatePerSec = tonumber(ARGV[2])
  local requested = tonumber(ARGV[3])

  local data = redis.call("HMGET", KEYS[1], "tokens", "lastRefillMs")
  local tokens = tonumber(data[1])
  local lastRefillMs = tonumber(data[2])

  if tokens == nil or lastRefillMs == nil then
    tokens = capacity
    lastRefillMs = nowMs
  else
    local elapsedSec = math.max(0, (nowMs - lastRefillMs) / 1000)
    tokens = math.min(capacity, tokens + (elapsedSec * refillRatePerSec))
    lastRefillMs = nowMs
  end

  local allowed = 0
  local retryAfter = 0

  if tokens >= requested then
    tokens = tokens - requested
    allowed = 1
  else
    local deficit = requested - tokens
    retryAfter = math.max(1, math.ceil(deficit / refillRatePerSec))
  end

  local fullRefillSeconds = math.max(1, math.ceil((capacity - tokens) / refillRatePerSec))
  local idleTtlSeconds = math.max(60, math.ceil((capacity / refillRatePerSec) * 2))

  redis.call("HMSET", KEYS[1], "tokens", tostring(tokens), "lastRefillMs", tostring(lastRefillMs))
  redis.call("EXPIRE", KEYS[1], idleTtlSeconds)

  return {allowed, math.floor(tokens), fullRefillSeconds, retryAfter}
`;

async function consumeTokenBucket({
  redisClient,
  identifier,
  limit,
  windowSeconds,
  burstCapacity,
  refillRatePerSec,
  cost = 1,
  keyPrefix = "ratelimit",
  commandTimeoutMs = 2000
}) {
  const capacity = burstCapacity ?? limit;
  const rate = refillRatePerSec ?? (limit && windowSeconds ? limit / windowSeconds : null);

  if (
    !identifier ||
    typeof identifier !== "string" ||
    !Number.isFinite(capacity) ||
    capacity < 1 ||
    !Number.isFinite(rate) ||
    rate <= 0 ||
    !Number.isFinite(cost) ||
    cost < 1
  ) {
    throw new Error("Invalid token-bucket rate-limit configuration");
  }

  const key = `${keyPrefix}:tb:{${identifier}}`;

  const result = await withTimeout(
    redisClient.eval(TOKEN_BUCKET_SCRIPT, {
      keys: [key],
      arguments: [String(capacity), String(rate), String(cost)]
    }),
    commandTimeoutMs,
    "token_bucket_eval"
  );

  const allowed = Number(result[0]) === 1;
  const remaining = Math.max(0, Number(result[1]));
  const resetIn = Math.max(0, Number(result[2]));
  const retryAfter = allowed ? 0 : Math.max(1, Number(result[3]));

  return {
    algorithm: "token-bucket",
    allowed,
    limit: Math.floor(capacity),
    totalRequests: Math.floor(capacity) - remaining,
    remaining,
    resetIn,
    retryAfter
  };
}

module.exports = {
  consumeTokenBucket,
  TOKEN_BUCKET_SCRIPT
};
