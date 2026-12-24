const { withTimeout } = require("../config/redis");

// Uses Redis server TIME inside Lua to prevent clock skew across app instances.
const FIXED_WINDOW_SCRIPT = `
  if redis.replicate_commands then
    redis.replicate_commands()
  end

  local t = redis.call("TIME")
  local nowMs = (tonumber(t[1]) * 1000) + math.floor(tonumber(t[2]) / 1000)
  local windowMs = tonumber(ARGV[1]) * 1000
  local limit = tonumber(ARGV[2])

  local windowId = math.floor(nowMs / windowMs)
  local windowEndMs = (windowId + 1) * windowMs
  local resetSeconds = math.max(1, math.ceil((windowEndMs - nowMs) / 1000))

  local key = KEYS[1] .. ":" .. tostring(windowId)
  local current = redis.call("INCR", key)

  if current == 1 then
    redis.call("EXPIRE", key, resetSeconds)
  end

  local ttl = redis.call("TTL", key)
  if ttl < 0 then
    ttl = resetSeconds
    redis.call("EXPIRE", key, ttl)
  end

  if current > limit then
    return {0, current, ttl}
  end

  return {1, current, ttl}
`;

async function consumeFixedWindow({
  redisClient,
  identifier,
  limit,
  windowSeconds,
  keyPrefix = "ratelimit",
  commandTimeoutMs = 2000
}) {
  if (
    !identifier ||
    typeof identifier !== "string" ||
    !Number.isInteger(limit) ||
    limit < 1 ||
    !Number.isInteger(windowSeconds) ||
    windowSeconds < 1
  ) {
    throw new Error("Invalid fixed-window rate-limit configuration");
  }

  // Hash-tag braces keep all keys for an identifier on the same Redis Cluster slot.
  const baseKey = `${keyPrefix}:fw:{${identifier}}`;

  const result = await withTimeout(
    redisClient.eval(FIXED_WINDOW_SCRIPT, {
      keys: [baseKey],
      arguments: [String(windowSeconds), String(limit)]
    }),
    commandTimeoutMs,
    "fixed_window_eval"
  );

  const allowed = Number(result[0]) === 1;
  const totalRequests = Number(result[1]);
  const resetIn = Math.max(0, Number(result[2]));

  return {
    algorithm: "fixed-window",
    allowed,
    limit,
    totalRequests,
    remaining: Math.max(0, limit - totalRequests),
    resetIn,
    retryAfter: allowed ? 0 : Math.max(1, resetIn)
  };
}

module.exports = {
  consumeFixedWindow,
  FIXED_WINDOW_SCRIPT
};
