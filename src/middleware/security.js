function securityHeaders({ isProduction = false } = {}) {
  return function (req, res, next) {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("X-DNS-Prefetch-Control", "off");
    res.setHeader("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'");
    res.setHeader("Permissions-Policy", "geolocation=(), microphone=(), camera=()");
    if (isProduction) {
      res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
    }
    next();
  };
}

function corsMiddleware({ allowedOrigins = [] } = {}) {
  const allowSet = new Set(allowedOrigins);

  return function (req, res, next) {
    const origin = req.headers.origin;
    if (!origin || allowSet.size === 0) {
      return next();
    }

    if (allowSet.has(origin)) {
      res.setHeader("Access-Control-Allow-Origin", origin);
      res.setHeader("Vary", "Origin");
      res.setHeader("Access-Control-Allow-Methods", "GET,POST,DELETE,OPTIONS");
      res.setHeader("Access-Control-Allow-Headers", "Content-Type,Authorization,X-API-Key,X-Request-Id");
      res.setHeader(
        "Access-Control-Expose-Headers",
        "X-Request-Id,X-RateLimit-Limit,X-RateLimit-Remaining,X-RateLimit-Reset,RateLimit-Limit,RateLimit-Remaining,RateLimit-Reset,RateLimit-Policy,Retry-After"
      );
      if (req.method === "OPTIONS") {
        return res.status(204).end();
      }
    } else if (req.method === "OPTIONS") {
      return res.status(403).json({
        success: false,
        message: "CORS origin denied"
      });
    }

    return next();
  };
}

module.exports = {
  securityHeaders,
  corsMiddleware
};
