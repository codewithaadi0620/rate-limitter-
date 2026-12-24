const path = require("node:path");
const express = require("express");
const requestContext = require("./middleware/requestContext");
const { securityHeaders, corsMiddleware } = require("./middleware/security");
const { notFoundHandler, createErrorHandler } = require("./middleware/errorHandler");
const createHealthRoutes = require("./routes/healthRoutes");
const createApiRoutes = require("./routes/testRoutes");
const createAdminRoutes = require("./routes/adminRoutes");

const PUBLIC_DIR = path.resolve(__dirname, "../public");

function dashboardCsp(req, res, next) {
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'"
  );
  next();
}

function createApp({ redisClient, policyStore, config, logger, metrics }) {
  const app = express();

  app.disable("x-powered-by");
  app.set("trust proxy", config.trustProxy);

  app.use(requestContext({ logger, metrics }));
  app.use(securityHeaders({ isProduction: config.isProduction }));
  app.use(corsMiddleware({ allowedOrigins: config.corsOrigins }));
  app.use(express.json({ limit: config.server.jsonBodyLimit }));

  // Public health, readiness, and Prometheus metrics
  app.use(createHealthRoutes({ redisClient, policyStore, config, metrics, logger }));

  // Full-stack observability & management dashboard (relaxed CSP for same-origin UI assets only)
  app.use("/dashboard", dashboardCsp, express.static(PUBLIC_DIR));
  app.get("/", dashboardCsp, (req, res) => {
    res.sendFile(path.join(PUBLIC_DIR, "index.html"));
  });
  app.use(
    ["/styles.css", "/app.js"],
    dashboardCsp,
    (req, res) => {
      res.sendFile(path.join(PUBLIC_DIR, req.baseUrl.replace(/^\//, "")));
    }
  );

  // Rate-limited & admin APIs keep strict default-src 'none' CSP
  app.use("/api", createApiRoutes({ redisClient, policyStore, config, logger, metrics }));
  app.use("/api/v1/admin", createAdminRoutes({ redisClient, policyStore, config, metrics }));

  app.use(notFoundHandler);
  app.use(createErrorHandler({ isProduction: config.isProduction, logger }));

  return app;
}

module.exports = {
  createApp
};
