const { withTimeout } = require("../config/redis");

// Sliding Window Counter (weighted two-bucket approximation):
// O(1) memory, reduces fixed-window boundary bursts, and uses Redis TIME.
const SLIDING_WINDOW_SCRIPT = `
  if redis.replicate_commands then
    redis.replicate_commands()
  end

  local t = redis.call("TIME")
  local nowMs = (tonumber(t[1]) * 1000) + math.floor(tonumber(t[2]) / 1000)
  local windowSeconds = tonumber(ARGV[1])
  local windowMs = windowSeconds * 1000
  local limit = tonumber(ARGV[2])

  local currentWindowId = math.floor(nowMs / windowMs)
  local prevWindowId = currentWindowId - 1
  local elapsedMs = nowMs - (currentWindowId * windowMs)
  local prevWeight = (windowMs - elapsedMs) / windowMs

  local currKey = KEYS[1] .. ":" .. tostring(currentWindowId)
  local prevKey = KEYS[1] .. ":" .. tostring(prevWindowId)

  local prevCount = tonumber(redis.call("GET", prevKey) or "0")
  local currCount = tonumber(redis.call("GET", currKey) or "0")

  local estimatedCount = (prevCount * prevWeight) + currCount
  local resetSeconds = math.max(1, math.ceil((windowMs - elapsedMs) / 1000))

  if estimatedCount + 1 > limit then
    local remaining = math.max(0, math.floor(limit - estimatedCount))
    return {0, math.ceil(estimatedCount), remaining, resetSeconds}
  end

  local updatedCurr = redis.call("INCR", currKey)
  if updatedCurr == 1 then
    redis.call("EXPIRE", currKey, windowSeconds * 2)
  end

  local updatedEstimate = (prevCount * prevWeight) + updatedCurr
  local remaining = math.max(0, math.floor(limit - updatedEstimate))
  return {1, math.ceil(updatedEstimate), remaining, resetSeconds}
`;

async function consumeSlidingWindow({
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
    throw new Error("Invalid sliding-window rate-limit configuration");
  }

  // Both current and previous window keys share {identifier} hash tag for Redis Cluster.
  const baseKey = `${keyPrefix}:sw:{${identifier}}`;

  const result = await withTimeout(
    redisClient.eval(SLIDING_WINDOW_SCRIPT, {
      keys: [baseKey],
      arguments: [String(windowSeconds), String(limit)]
    }),
    commandTimeoutMs,
    "sliding_window_eval"
  );

  const allowed = Number(result[0]) === 1;
  const totalRequests = Number(result[1]);
  const remaining = Math.max(0, Number(result[2]));
  const resetIn = Math.max(0, Number(result[3]));

  return {
    algorithm: "sliding-window",
    allowed,
    limit,
    totalRequests,
    remaining,
    resetIn,
    retryAfter: allowed ? 0 : Math.max(1, resetIn)
  };
}

module.exports = {
  consumeSlidingWindow,
  SLIDING_WINDOW_SCRIPT
};
