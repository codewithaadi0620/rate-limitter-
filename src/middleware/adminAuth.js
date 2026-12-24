const { constantTimeEquals, extractApiKeyFromRequest } = require("../utils/apiKey");

function adminAuth({ adminApiKey } = {}) {
  return function (req, res, next) {
    if (!adminApiKey) {
      return res.status(404).json({
        success: false,
        message: "Admin API is disabled",
        requestId: req.requestId
      });
    }

    const providedKey = extractApiKeyFromRequest(req);
    if (!providedKey || !constantTimeEquals(providedKey, adminApiKey)) {
      res.setHeader("WWW-Authenticate", 'Bearer realm="RateGuard-Admin"');
      return res.status(401).json({
        success: false,
        message: "Unauthorized",
        requestId: req.requestId
      });
    }

    return next();
  };
}

module.exports = adminAuth;
