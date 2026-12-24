const LEVEL_WEIGHT = Object.freeze({
  debug: 10,
  info: 20,
  warn: 30,
  error: 40,
  silent: 100
});

const SENSITIVE_KEY_PATTERN = /(authorization|api[-_]?key|password|secret|token|cookie|set-cookie|pepper)/i;

function sanitizeValue(value, depth = 0) {
  if (depth > 5) return "[Truncated]";
  if (value === null || value === undefined) return value;
  if (value instanceof Error) {
    return {
      name: value.name,
      message: value.message,
      code: value.code
    };
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeValue(item, depth + 1));
  }
  if (typeof value === "object") {
    const output = {};
    for (const [key, val] of Object.entries(value)) {
      if (SENSITIVE_KEY_PATTERN.test(key)) {
        output[key] = "[REDACTED]";
      } else {
        output[key] = sanitizeValue(val, depth + 1);
      }
    }
    return output;
  }
  return value;
}

function createLogger({ level = "info", stream = process.stdout, errorStream = process.stderr } = {}) {
  const threshold = LEVEL_WEIGHT[level] ?? LEVEL_WEIGHT.info;

  function write(logLevel, message, meta) {
    if ((LEVEL_WEIGHT[logLevel] ?? 0) < threshold) return;

    const entry = {
      timestamp: new Date().toISOString(),
      level: logLevel,
      service: "rateguard",
      message,
      ...(meta ? sanitizeValue(meta) : {})
    };

    const line = `${JSON.stringify(entry)}\n`;
    if (logLevel === "error" || logLevel === "warn") {
      errorStream.write(line);
    } else {
      stream.write(line);
    }
  }

  return Object.freeze({
    debug: (message, meta) => write("debug", message, meta),
    info: (message, meta) => write("info", message, meta),
    warn: (message, meta) => write("warn", message, meta),
    error: (message, meta) => write("error", message, meta)
  });
}

module.exports = {
  createLogger,
  sanitizeValue
};
