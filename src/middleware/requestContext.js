const crypto = require("node:crypto");

const VALID_REQUEST_ID = /^[A-Za-z0-9._-]{1,128}$/;

function requestContext({ logger, metrics } = {}) {
  return function (req, res, next) {
    const incomingId = req.headers["x-request-id"];
    const requestId =
      typeof incomingId === "string" && VALID_REQUEST_ID.test(incomingId)
        ? incomingId
        : crypto.randomUUID();

    req.requestId = requestId;
    res.setHeader("X-Request-Id", requestId);

    const startNs = process.hrtime.bigint();

    res.on("finish", () => {
      const durationSeconds = Number(process.hrtime.bigint() - startNs) / 1e9;
      const routePath =
        req.route && req.route.path
          ? `${req.baseUrl || ""}${req.route.path}`
          : req.path === "/health" || req.path === "/livez" || req.path === "/readyz" || req.path === "/metrics"
            ? req.path
            : "unmatched";

      metrics?.recordHttpRequest({
        method: req.method,
        route: routePath,
        statusCode: res.statusCode,
        durationSeconds
      });

      logger?.info("http_request", {
        requestId,
        method: req.method,
        route: routePath,
        statusCode: res.statusCode,
        durationMs: Number((durationSeconds * 1000).toFixed(2)),
        clientId: req.apiClient?.prefix || null
      });
    });

    next();
  };
}

module.exports = requestContext;
