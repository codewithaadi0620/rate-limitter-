const { extractApiKeyFromRequest } = require("../utils/apiKey");

function apiKeyAuth({ policyStore, required = false, logger } = {}) {
  return async function (req, res, next) {
    const rawKey = extractApiKeyFromRequest(req);

    if (!rawKey) {
      if (required) {
        res.setHeader("WWW-Authenticate", 'Bearer realm="RateGuard"');
        return res.status(401).json({
          success: false,
          message: "API key required",
          requestId: req.requestId
        });
      }
      return next();
    }

    if (!policyStore) {
      return res.status(503).json({
        success: false,
        message: "Authentication store unavailable",
        requestId: req.requestId
      });
    }

    try {
      const client = await policyStore.resolveApiKey(rawKey);
      if (!client) {
        res.setHeader("WWW-Authenticate", 'Bearer realm="RateGuard", error="invalid_token"');
        return res.status(401).json({
          success: false,
          message: "Invalid, expired, or revoked API key",
          requestId: req.requestId
        });
      }

      req.apiClient = {
        id: client.id,
        prefix: client.prefix,
        name: client.name,
        ownerEmail: client.ownerEmail
      };
      req.rateLimitPolicy = client.policy;
      return next();
    } catch (error) {
      logger?.error("API key lookup failed", { requestId: req.requestId, error });
      return res.status(503).json({
        success: false,
        message: "Authentication service unavailable",
        requestId: req.requestId
      });
    }
  };
}

module.exports = apiKeyAuth;
