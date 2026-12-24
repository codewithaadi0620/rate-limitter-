const express = require("express");
const { withTimeout } = require("../config/redis");
const { constantTimeEquals, extractApiKeyFromRequest } = require("../utils/apiKey");
const { version } = require("../../package.json");

function createHealthRoutes({ redisClient, policyStore, config, metrics, logger }) {
  const router = express.Router();

  const livenessHandler = (req, res) => {
    return res.status(200).json({
      success: true,
      status: "ok",
      message: "RateGuard API is running",
      version,
      uptimeSeconds: Math.floor(process.uptime())
    });
  };

  router.get("/health", livenessHandler);
  router.get("/livez", livenessHandler);

  const readinessHandler = async (req, res) => {
    const checks = {
      redis: "unknown",
      policyStore: policyStore ? policyStore.backend : "none"
    };
    let ready = true;

    try {
      const pong = await withTimeout(
        redisClient.ping(),
        config.redis.commandTimeoutMs,
        "health_ping"
      );
      checks.redis = pong === "PONG" ? "ok" : String(pong);
      metrics?.setRedisUp(true);
    } catch (error) {
      ready = false;
      checks.redis = "unavailable";
      metrics?.setRedisUp(false);
      metrics?.recordRedisError("health_ping");
      logger?.warn("Redis readiness check failed", { requestId: req.requestId, error });
    }

    if (policyStore && policyStore.backend === "postgres") {
      try {
        await withTimeout(
          policyStore.ping(),
          config.redis.commandTimeoutMs,
          "postgres_ping"
        );
        checks.postgres = "ok";
      } catch (error) {
        ready = false;
        checks.postgres = "unavailable";
        logger?.warn("PostgreSQL readiness check failed", { requestId: req.requestId, error });
      }
    }

    if (!ready) {
      return res.status(503).json({
        success: false,
        status: "degraded",
        message: "Redis is unavailable",
        checks
      });
    }

    return res.status(200).json({
      success: true,
      status: "ready",
      redis: "PONG",
      checks
    });
  };

  router.get("/readyz", readinessHandler);
  router.get("/redis-health", readinessHandler);

  router.get("/metrics", (req, res) => {
    if (config.metricsAuthToken) {
      const provided = extractApiKeyFromRequest(req);
      if (!provided || !constantTimeEquals(provided, config.metricsAuthToken)) {
        return res.status(401).json({
          success: false,
          message: "Unauthorized",
          requestId: req.requestId
        });
      }
    }

    res.setHeader("Content-Type", "text/plain; version=0.0.4; charset=utf-8");
    return res.status(200).send(metrics.renderPrometheus());
  });

  return router;
}

module.exports = createHealthRoutes;
