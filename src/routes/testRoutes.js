const express = require("express");
const apiKeyAuth = require("../middleware/apiKeyAuth");
const rateLimiter = require("../middleware/rateLimiter");

function createApiRoutes({ redisClient, policyStore, config, logger, metrics }) {
  const router = express.Router();

  const buildLimiter = (overrides = {}) =>
    rateLimiter({
      redisClient,
      policyStore,
      algorithm: overrides.algorithm ?? config.rateLimit.defaultAlgorithm,
      limit: overrides.limit ?? config.rateLimit.defaultLimit,
      windowSeconds: overrides.windowSeconds ?? config.rateLimit.defaultWindowSeconds,
      failMode: overrides.failMode ?? config.rateLimit.failMode,
      keyPrefix: config.redis.keyPrefix,
      commandTimeoutMs: config.redis.commandTimeoutMs,
      logger,
      metrics
    });

  // Backward-compatible Day 1–2 endpoint (supports API key policy & route rule overrides)
  router.get(
    "/limited",
    apiKeyAuth({ policyStore, required: config.rateLimit.requireApiKey, logger }),
    buildLimiter(),
    (req, res) => {
      return res.status(200).json({
        success: true,
        message: "Request allowed by RateGuard",
        requestId: req.requestId,
        client: req.apiClient ? { prefix: req.apiClient.prefix, name: req.apiClient.name } : null,
        policy: req.rateLimitPolicy ? req.rateLimitPolicy.name : "default"
      });
    }
  );

  const resourceHandler = (req, res) => {
    return res.status(200).json({
      success: true,
      message: "Request allowed by RateGuard",
      method: req.method,
      requestId: req.requestId,
      matchedRule: req.matchedRouteRule
        ? { method: req.matchedRouteRule.method, pathPattern: req.matchedRouteRule.pathPattern }
        : null,
      policy: req.rateLimitPolicy
        ? {
            name: req.rateLimitPolicy.name,
            algorithm: req.rateLimitPolicy.algorithm,
            limit: req.rateLimitPolicy.limit,
            windowSeconds: req.rateLimitPolicy.windowSeconds
          }
        : {
            name: "default",
            algorithm: config.rateLimit.defaultAlgorithm,
            limit: config.rateLimit.defaultLimit,
            windowSeconds: config.rateLimit.defaultWindowSeconds
          }
    });
  };

  router.get(
    "/v1/resource",
    apiKeyAuth({ policyStore, required: config.rateLimit.requireApiKey, logger }),
    buildLimiter(),
    resourceHandler
  );

  router.post(
    "/v1/resource",
    apiKeyAuth({ policyStore, required: config.rateLimit.requireApiKey, logger }),
    buildLimiter(),
    resourceHandler
  );

  router.get(
    "/v1/status",
    apiKeyAuth({ policyStore, required: true, logger }),
    (req, res) => {
      return res.status(200).json({
        success: true,
        client: {
          id: req.apiClient.id,
          prefix: req.apiClient.prefix,
          name: req.apiClient.name
        },
        policy: req.rateLimitPolicy,
        requestId: req.requestId
      });
    }
  );

  return router;
}

module.exports = createApiRoutes;
