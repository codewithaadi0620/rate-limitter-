const express = require("express");
const adminAuth = require("../middleware/adminAuth");
const { SUPPORTED_ALGORITHMS, consumeRateLimit } = require("../algorithms");
const { version } = require("../../package.json");

const ALLOWED_METHODS = new Set(["*", "GET", "POST", "PUT", "PATCH", "DELETE"]);

function createAdminRoutes({ redisClient, policyStore, config, metrics }) {
  const router = express.Router();

  router.use(adminAuth({ adminApiKey: config.adminApiKey }));

  async function audit(req, action, targetType, targetId, metadata = {}) {
    if (typeof policyStore.recordAudit === "function") {
      await policyStore.recordAudit({
        actor: "admin",
        action,
        targetType,
        targetId,
        metadata,
        requestId: req.requestId
      });
    }
  }

  router.get("/overview", async (req, res) => {
    const [policies, keys, rules, auditLogs] = await Promise.all([
      policyStore.listPolicies(),
      policyStore.listApiKeys(),
      typeof policyStore.listRouteRules === "function" ? policyStore.listRouteRules() : [],
      typeof policyStore.listAuditLogs === "function" ? policyStore.listAuditLogs(20) : []
    ]);

    const snapshot = metrics
      ? metrics.getSnapshot()
      : { redisUp: false, uptimeSeconds: Math.floor(process.uptime()), http: { total: 0 }, decisions: { total: 0, allowed: 0, blocked: 0, failClosed: 0, failOpen: 0, byAlgorithm: {}, byPolicy: {} }, redisErrors: 0, recentEvents: [] };

    return res.status(200).json({
      success: true,
      data: {
        version,
        environment: config.nodeEnv,
        backend: policyStore.backend,
        defaults: {
          algorithm: config.rateLimit.defaultAlgorithm,
          limit: config.rateLimit.defaultLimit,
          windowSeconds: config.rateLimit.defaultWindowSeconds,
          failMode: config.rateLimit.failMode,
          requireApiKey: config.rateLimit.requireApiKey
        },
        counts: {
          policies: policies.length,
          activeKeys: keys.filter((k) => k.isActive).length,
          revokedKeys: keys.filter((k) => !k.isActive).length,
          routeRules: rules.length
        },
        metrics: snapshot,
        recentAudit: auditLogs
      }
    });
  });

  router.get("/policies", async (req, res) => {
    const policies = await policyStore.listPolicies();
    return res.status(200).json({
      success: true,
      backend: policyStore.backend,
      data: policies
    });
  });

  router.post("/policies", async (req, res) => {
    const {
      name,
      algorithm = config.rateLimit.defaultAlgorithm,
      limit,
      windowSeconds,
      burstCapacity = null,
      refillRatePerSec = null,
      failMode = null
    } = req.body || {};

    if (!name || typeof name !== "string" || name.trim().length < 2 || name.trim().length > 80) {
      return res.status(400).json({
        success: false,
        message: "Policy name must be a string between 2 and 80 characters",
        requestId: req.requestId
      });
    }
    if (!SUPPORTED_ALGORITHMS.includes(algorithm)) {
      return res.status(400).json({
        success: false,
        message: `algorithm must be one of: ${SUPPORTED_ALGORITHMS.join(", ")}`,
        requestId: req.requestId
      });
    }
    if (!Number.isInteger(limit) || limit < 1) {
      return res.status(400).json({
        success: false,
        message: "limit must be a positive integer",
        requestId: req.requestId
      });
    }
    if (!Number.isInteger(windowSeconds) || windowSeconds < 1) {
      return res.status(400).json({
        success: false,
        message: "windowSeconds must be a positive integer",
        requestId: req.requestId
      });
    }
    if (failMode !== null && !["open", "closed"].includes(failMode)) {
      return res.status(400).json({
        success: false,
        message: 'failMode must be "open", "closed", or null',
        requestId: req.requestId
      });
    }
    if (burstCapacity !== null && (!Number.isFinite(burstCapacity) || burstCapacity < 1)) {
      return res.status(400).json({
        success: false,
        message: "burstCapacity must be a positive number",
        requestId: req.requestId
      });
    }
    if (refillRatePerSec !== null && (!Number.isFinite(refillRatePerSec) || refillRatePerSec <= 0)) {
      return res.status(400).json({
        success: false,
        message: "refillRatePerSec must be a positive number",
        requestId: req.requestId
      });
    }

    const policy = await policyStore.createPolicy({
      name: name.trim(),
      algorithm,
      limit,
      windowSeconds,
      burstCapacity,
      refillRatePerSec,
      failMode
    });

    await audit(req, "policy.created", "policy", policy.id, {
      name: policy.name,
      algorithm: policy.algorithm,
      limit: policy.limit,
      windowSeconds: policy.windowSeconds
    });

    return res.status(201).json({
      success: true,
      data: policy
    });
  });

  router.patch("/policies/:id", async (req, res) => {
    const { algorithm, limit, windowSeconds, burstCapacity, refillRatePerSec, failMode } = req.body || {};

    if (algorithm !== undefined && !SUPPORTED_ALGORITHMS.includes(algorithm)) {
      return res.status(400).json({
        success: false,
        message: `algorithm must be one of: ${SUPPORTED_ALGORITHMS.join(", ")}`,
        requestId: req.requestId
      });
    }
    if (limit !== undefined && (!Number.isInteger(limit) || limit < 1)) {
      return res.status(400).json({
        success: false,
        message: "limit must be a positive integer",
        requestId: req.requestId
      });
    }
    if (windowSeconds !== undefined && (!Number.isInteger(windowSeconds) || windowSeconds < 1)) {
      return res.status(400).json({
        success: false,
        message: "windowSeconds must be a positive integer",
        requestId: req.requestId
      });
    }
    if (failMode !== undefined && failMode !== null && !["open", "closed"].includes(failMode)) {
      return res.status(400).json({
        success: false,
        message: 'failMode must be "open", "closed", or null',
        requestId: req.requestId
      });
    }

    const updated = await policyStore.updatePolicy(req.params.id, {
      algorithm,
      limit,
      windowSeconds,
      burstCapacity,
      refillRatePerSec,
      failMode
    });
    if (!updated) {
      return res.status(404).json({
        success: false,
        message: "Policy not found",
        requestId: req.requestId
      });
    }

    await audit(req, "policy.updated", "policy", updated.id, {
      name: updated.name,
      algorithm: updated.algorithm,
      limit: updated.limit,
      windowSeconds: updated.windowSeconds
    });

    return res.status(200).json({
      success: true,
      data: updated
    });
  });

  router.delete("/policies/:id", async (req, res) => {
    const deleted = await policyStore.deletePolicy(req.params.id);
    if (!deleted) {
      return res.status(404).json({
        success: false,
        message: "Policy not found",
        requestId: req.requestId
      });
    }

    await audit(req, "policy.deleted", "policy", req.params.id);
    return res.status(200).json({
      success: true,
      message: "Policy deleted"
    });
  });

  router.get("/rules", async (req, res) => {
    const rules = await policyStore.listRouteRules();
    return res.status(200).json({
      success: true,
      backend: policyStore.backend,
      data: rules
    });
  });

  router.post("/rules", async (req, res) => {
    const { method = "*", pathPattern, policyId, priority = 100 } = req.body || {};
    const normMethod = String(method).trim().toUpperCase();

    if (!ALLOWED_METHODS.has(normMethod)) {
      return res.status(400).json({
        success: false,
        message: `method must be one of: ${Array.from(ALLOWED_METHODS).join(", ")}`,
        requestId: req.requestId
      });
    }
    if (!pathPattern || typeof pathPattern !== "string" || !pathPattern.startsWith("/") || pathPattern.length > 255) {
      return res.status(400).json({
        success: false,
        message: 'pathPattern must start with "/" (e.g. "/api/v1/resource" or "/api/v1/*")',
        requestId: req.requestId
      });
    }
    if (!policyId || typeof policyId !== "string") {
      return res.status(400).json({
        success: false,
        message: "policyId is required",
        requestId: req.requestId
      });
    }
    if (!Number.isInteger(priority) || priority < 0 || priority > 10000) {
      return res.status(400).json({
        success: false,
        message: "priority must be an integer between 0 and 10000",
        requestId: req.requestId
      });
    }

    const rule = await policyStore.createRouteRule({
      method: normMethod,
      pathPattern: pathPattern.trim(),
      policyId,
      priority
    });

    await audit(req, "rule.created", "route_rule", rule.id, {
      method: rule.method,
      pathPattern: rule.pathPattern,
      policyId: rule.policyId,
      priority: rule.priority
    });

    return res.status(201).json({
      success: true,
      data: rule
    });
  });

  router.delete("/rules/:id", async (req, res) => {
    const deleted = await policyStore.deleteRouteRule(req.params.id);
    if (!deleted) {
      return res.status(404).json({
        success: false,
        message: "Route rule not found",
        requestId: req.requestId
      });
    }

    await audit(req, "rule.deleted", "route_rule", req.params.id);
    return res.status(200).json({
      success: true,
      message: "Route rule deleted"
    });
  });

  router.get("/keys", async (req, res) => {
    const keys = await policyStore.listApiKeys();
    return res.status(200).json({
      success: true,
      backend: policyStore.backend,
      data: keys
    });
  });

  router.post("/keys", async (req, res) => {
    const { name, ownerEmail = null, policyId = "default", expiresAt = null } = req.body || {};

    if (!name || typeof name !== "string" || name.trim().length < 2 || name.trim().length > 100) {
      return res.status(400).json({
        success: false,
        message: "Key name must be a string between 2 and 100 characters",
        requestId: req.requestId
      });
    }
    if (expiresAt !== null) {
      const parsedDate = new Date(expiresAt);
      if (Number.isNaN(parsedDate.getTime()) || parsedDate.getTime() <= Date.now()) {
        return res.status(400).json({
          success: false,
          message: "expiresAt must be a valid future ISO timestamp",
          requestId: req.requestId
        });
      }
    }

    const created = await policyStore.createApiKey({
      name: name.trim(),
      ownerEmail: typeof ownerEmail === "string" ? ownerEmail.trim() || null : null,
      policyId,
      expiresAt
    });

    await audit(req, "key.created", "api_key", created.record.id, {
      prefix: created.record.prefix,
      name: created.record.name,
      policyId: created.record.policyId
    });

    return res.status(201).json({
      success: true,
      warning: "Store this API key securely now. It will not be shown again.",
      apiKey: created.apiKey,
      data: created.record
    });
  });

  router.delete("/keys/:id", async (req, res) => {
    const revoked = await policyStore.revokeApiKey(req.params.id);
    if (!revoked) {
      return res.status(404).json({
        success: false,
        message: "API key not found or already revoked",
        requestId: req.requestId
      });
    }

    await audit(req, "key.revoked", "api_key", req.params.id);
    return res.status(200).json({
      success: true,
      message: "API key revoked"
    });
  });

  router.get("/audit", async (req, res) => {
    const logs = await policyStore.listAuditLogs(req.query.limit || 50);
    return res.status(200).json({
      success: true,
      backend: policyStore.backend,
      data: logs
    });
  });

  // Live simulator executing actual atomic Lua scripts against Redis
  router.post("/simulate", async (req, res) => {
    const {
      algorithm = config.rateLimit.defaultAlgorithm,
      limit = 5,
      windowSeconds = 30,
      burstCapacity = null,
      refillRatePerSec = null,
      identifier = `sim-${Date.now()}`,
      requests = 6,
      mode = "concurrent"
    } = req.body || {};

    if (!SUPPORTED_ALGORITHMS.includes(algorithm)) {
      return res.status(400).json({
        success: false,
        message: `algorithm must be one of: ${SUPPORTED_ALGORITHMS.join(", ")}`
      });
    }
    const safeLimit = Number(limit);
    const safeWindow = Number(windowSeconds);
    const safeCount = Math.min(Math.max(1, Number(requests) || 1), 25);
    if (!Number.isInteger(safeLimit) || safeLimit < 1 || !Number.isInteger(safeWindow) || safeWindow < 1) {
      return res.status(400).json({
        success: false,
        message: "limit and windowSeconds must be positive integers"
      });
    }
    const cleanId = `sim:${String(identifier).trim().slice(0, 64) || "default"}`;

    const runOne = async (index) => {
      const startNs = process.hrtime.bigint();
      const result = await consumeRateLimit({
        redisClient,
        algorithm,
        identifier: cleanId,
        limit: safeLimit,
        windowSeconds: safeWindow,
        burstCapacity: burstCapacity ? Number(burstCapacity) : undefined,
        refillRatePerSec: refillRatePerSec ? Number(refillRatePerSec) : undefined,
        keyPrefix: `${config.redis.keyPrefix}:sim`,
        commandTimeoutMs: config.redis.commandTimeoutMs
      });
      const latencyMs = Number((Number(process.hrtime.bigint() - startNs) / 1e6).toFixed(2));
      return {
        index: index + 1,
        status: result.allowed ? 200 : 429,
        latencyMs,
        ...result
      };
    };

    const results =
      mode === "sequential"
        ? await (async () => {
            const list = [];
            for (let i = 0; i < safeCount; i++) {
              list.push(await runOne(i));
            }
            return list;
          })()
        : await Promise.all(Array.from({ length: safeCount }, (_, i) => runOne(i)));

    return res.status(200).json({
      success: true,
      data: {
        algorithm,
        mode,
        limit: safeLimit,
        windowSeconds: safeWindow,
        identifier: cleanId,
        summary: {
          total: results.length,
          allowed: results.filter((r) => r.allowed).length,
          blocked: results.filter((r) => !r.allowed).length,
          avgLatencyMs: Number(
            (results.reduce((sum, r) => sum + r.latencyMs, 0) / results.length).toFixed(2)
          )
        },
        results
      }
    });
  });

  return router;
}

module.exports = createAdminRoutes;
