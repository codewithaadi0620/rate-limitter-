const { consumeRateLimit } = require("../algorithms");

function normalizeIdentifier(req) {
  if (req.apiClient?.id) {
    return `key:${req.apiClient.id}`;
  }
  const ip = req.ip || req.socket?.remoteAddress || "unknown";
  return `ip:${ip}`;
}

function setRateLimitHeaders(res, result, windowSeconds) {
  // Legacy headers (backward compatible with Day 1–2 clients)
  res.setHeader("X-RateLimit-Limit", String(result.limit));
  res.setHeader("X-RateLimit-Remaining", String(result.remaining));
  res.setHeader("X-RateLimit-Reset", String(result.resetIn));

  // Standardized IETF RateLimit headers
  res.setHeader("RateLimit-Limit", String(result.limit));
  res.setHeader("RateLimit-Remaining", String(result.remaining));
  res.setHeader("RateLimit-Reset", String(result.resetIn));
  if (windowSeconds) {
    res.setHeader("RateLimit-Policy", `${result.limit};w=${windowSeconds}`);
  }
}

function rateLimiter({
  redisClient,
  policyStore = null,
  algorithm = "fixed-window",
  limit = 5,
  windowSeconds = 60,
  burstCapacity = null,
  refillRatePerSec = null,
  failMode = "closed",
  keyPrefix = "ratelimit",
  commandTimeoutMs = 2000,
  logger,
  metrics
} = {}) {
  return async function (req, res, next) {
    const fullPath = `${req.baseUrl || ""}${req.path || ""}` || req.originalUrl?.split("?")[0] || "/";

    // Precedence: API-key policy > matching route rule > route/default config
    let policy = req.rateLimitPolicy || null;
    if (!policy && policyStore && typeof policyStore.matchRouteRule === "function") {
      try {
        const matched = await policyStore.matchRouteRule(req.method, fullPath);
        if (matched) {
          policy = matched.policy;
          req.rateLimitPolicy = matched.policy;
          req.matchedRouteRule = matched.rule;
        }
      } catch (error) {
        logger?.warn("Route rule lookup failed, falling back to default policy", {
          requestId: req.requestId,
          error
        });
      }
    }

    const activePolicy = policy || {};
    const activeAlgorithm = activePolicy.algorithm || algorithm;
    const activeLimit = activePolicy.limit ?? limit;
    const activeWindowSeconds = activePolicy.windowSeconds ?? windowSeconds;
    const activeBurstCapacity = activePolicy.burstCapacity ?? burstCapacity;
    const activeRefillRatePerSec = activePolicy.refillRatePerSec ?? refillRatePerSec;
    const activeFailMode = activePolicy.failMode || failMode;
    const policyName = activePolicy.name || "route_default";
    const identifier = normalizeIdentifier(req);

    try {
      const result = await consumeRateLimit({
        redisClient,
        algorithm: activeAlgorithm,
        identifier,
        limit: activeLimit,
        windowSeconds: activeWindowSeconds,
        burstCapacity: activeBurstCapacity,
        refillRatePerSec: activeRefillRatePerSec,
        keyPrefix,
        commandTimeoutMs
      });

      setRateLimitHeaders(res, result, activeWindowSeconds);

      if (!result.allowed) {
        metrics?.recordDecision({
          algorithm: activeAlgorithm,
          outcome: "blocked",
          policy: policyName,
          route: fullPath,
          requestId: req.requestId
        });
        res.setHeader("Retry-After", String(result.retryAfter));

        return res.status(429).json({
          success: false,
          message: "Too many requests",
          algorithm: result.algorithm,
          limit: result.limit,
          remaining: 0,
          retryAfter: result.retryAfter,
          policy: policyName,
          requestId: req.requestId
        });
      }

      metrics?.recordDecision({
        algorithm: activeAlgorithm,
        outcome: "allowed",
        policy: policyName,
        route: fullPath,
        requestId: req.requestId
      });

      return next();
    } catch (error) {
      metrics?.recordRedisError("rate_limit_eval");
      logger?.error("Rate Limiter Error", {
        requestId: req.requestId,
        algorithm: activeAlgorithm,
        failMode: activeFailMode,
        policy: policyName,
        error
      });

      if (activeFailMode === "open") {
        metrics?.recordDecision({
          algorithm: activeAlgorithm,
          outcome: "error_fail_open",
          policy: policyName,
          route: fullPath,
          requestId: req.requestId
        });
        res.setHeader("X-RateLimit-Status", "degraded");
        return next();
      }

      metrics?.recordDecision({
        algorithm: activeAlgorithm,
        outcome: "error_fail_closed",
        policy: policyName,
        route: fullPath,
        requestId: req.requestId
      });

      return res.status(503).json({
        success: false,
        message: "Rate limiting service unavailable",
        requestId: req.requestId
      });
    }
  };
}

module.exports = rateLimiter;
