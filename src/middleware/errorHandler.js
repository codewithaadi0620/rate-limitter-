function notFoundHandler(req, res) {
  return res.status(404).json({
    success: false,
    message: "Route not found",
    requestId: req.requestId
  });
}

function createErrorHandler({ isProduction = false, logger } = {}) {
  // eslint-disable-next-line no-unused-vars
  return function errorHandler(err, req, res, _next) {
    if (res.headersSent) {
      return;
    }

    if (err instanceof SyntaxError && err.status === 400 && "body" in err) {
      return res.status(400).json({
        success: false,
        message: "Invalid JSON payload",
        requestId: req.requestId
      });
    }

    const statusCode =
      Number.isInteger(err.statusCode) && err.statusCode >= 400 && err.statusCode < 600
        ? err.statusCode
        : Number.isInteger(err.status) && err.status >= 400 && err.status < 600
          ? err.status
          : 500;

    if (statusCode >= 500) {
      logger?.error("Unhandled request error", { requestId: req.requestId, error: err });
    }

    const payload = {
      success: false,
      message: statusCode >= 500 && isProduction ? "Internal server error" : err.message || "Request failed",
      requestId: req.requestId
    };

    if (!isProduction && statusCode >= 500 && err.stack) {
      payload.stack = err.stack;
    }

    return res.status(statusCode).json(payload);
  };
}

module.exports = {
  notFoundHandler,
  createErrorHandler
};
