const DEFAULT_BUCKETS = Object.freeze([0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5]);
const MAX_RECENT_EVENTS = 50;

function escapeLabelValue(value) {
  return String(value)
    .replace(/\\/g, "\\\\")
    .replace(/"/g, '\\"')
    .replace(/\n/g, "\\n");
}

function formatLabels(labels) {
  const entries = Object.entries(labels || {});
  if (entries.length === 0) return "";
  return `{${entries.map(([k, v]) => `${k}="${escapeLabelValue(v)}"`).join(",")}}`;
}

function labelKey(labels) {
  return Object.entries(labels || {})
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${k}=${v}`)
    .join("|");
}

function createMetricsRegistry() {
  const httpRequests = new Map();
  const httpDurations = new Map();
  const decisions = new Map();
  const redisErrors = new Map();
  const recentEvents = [];
  let redisUp = 0;

  function incMap(map, labels, amount = 1) {
    const key = labelKey(labels);
    const existing = map.get(key);
    if (existing) {
      existing.value += amount;
    } else {
      map.set(key, { labels: { ...labels }, value: amount });
    }
  }

  function recordHttpRequest({ method, route, statusCode, durationSeconds }) {
    const normalizedLabels = {
      method: String(method || "UNKNOWN").toUpperCase(),
      route: route || "unmatched",
      status_code: String(statusCode || 0)
    };
    incMap(httpRequests, normalizedLabels);

    const histLabels = {
      method: normalizedLabels.method,
      route: normalizedLabels.route
    };
    const key = labelKey(histLabels);
    let hist = httpDurations.get(key);
    if (!hist) {
      hist = {
        labels: histLabels,
        buckets: DEFAULT_BUCKETS.map((le) => ({ le, count: 0 })),
        sum: 0,
        count: 0
      };
      httpDurations.set(key, hist);
    }

    const duration = Math.max(0, Number(durationSeconds) || 0);
    hist.sum += duration;
    hist.count += 1;
    for (const bucket of hist.buckets) {
      if (duration <= bucket.le) bucket.count += 1;
    }
  }

  function recordDecision({ algorithm, outcome, policy = "default", route = null, requestId = null }) {
    incMap(decisions, {
      algorithm: algorithm || "unknown",
      outcome: outcome || "unknown",
      policy: policy || "default"
    });

    recentEvents.unshift({
      timestamp: new Date().toISOString(),
      algorithm: algorithm || "unknown",
      outcome: outcome || "unknown",
      policy: policy || "default",
      route,
      requestId
    });
    if (recentEvents.length > MAX_RECENT_EVENTS) {
      recentEvents.length = MAX_RECENT_EVENTS;
    }
  }

  function recordRedisError(operation = "unknown") {
    incMap(redisErrors, { operation });
  }

  function setRedisUp(up) {
    redisUp = up ? 1 : 0;
  }

  function getSnapshot() {
    let totalHttpRequests = 0;
    const statusBreakdown = {};
    for (const item of httpRequests.values()) {
      totalHttpRequests += item.value;
      const bucket = `${String(item.labels.status_code)[0]}xx`;
      statusBreakdown[bucket] = (statusBreakdown[bucket] || 0) + item.value;
    }

    let allowed = 0;
    let blocked = 0;
    let failClosed = 0;
    let failOpen = 0;
    const byAlgorithm = {};
    const byPolicy = {};

    for (const item of decisions.values()) {
      const { algorithm, outcome, policy } = item.labels;
      if (!byAlgorithm[algorithm]) {
        byAlgorithm[algorithm] = { allowed: 0, blocked: 0, errors: 0 };
      }
      if (!byPolicy[policy]) {
        byPolicy[policy] = { allowed: 0, blocked: 0, errors: 0 };
      }

      if (outcome === "allowed") {
        allowed += item.value;
        byAlgorithm[algorithm].allowed += item.value;
        byPolicy[policy].allowed += item.value;
      } else if (outcome === "blocked") {
        blocked += item.value;
        byAlgorithm[algorithm].blocked += item.value;
        byPolicy[policy].blocked += item.value;
      } else if (outcome === "error_fail_closed") {
        failClosed += item.value;
        byAlgorithm[algorithm].errors += item.value;
        byPolicy[policy].errors += item.value;
      } else if (outcome === "error_fail_open") {
        failOpen += item.value;
        byAlgorithm[algorithm].errors += item.value;
        byPolicy[policy].errors += item.value;
      }
    }

    let totalRedisErrors = 0;
    for (const item of redisErrors.values()) {
      totalRedisErrors += item.value;
    }

    return {
      redisUp: redisUp === 1,
      uptimeSeconds: Math.floor(process.uptime()),
      http: {
        total: totalHttpRequests,
        statusBreakdown
      },
      decisions: {
        total: allowed + blocked + failClosed + failOpen,
        allowed,
        blocked,
        failClosed,
        failOpen,
        byAlgorithm,
        byPolicy
      },
      redisErrors: totalRedisErrors,
      recentEvents: recentEvents.slice(0, 25)
    };
  }

  function renderPrometheus() {
    const lines = [
      "# HELP rateguard_redis_up Whether the Redis rate-limit store is ready (1 = up, 0 = down).",
      "# TYPE rateguard_redis_up gauge",
      `rateguard_redis_up ${redisUp}`,
      "# HELP rateguard_process_uptime_seconds Process uptime in seconds.",
      "# TYPE rateguard_process_uptime_seconds gauge",
      `rateguard_process_uptime_seconds ${Math.floor(process.uptime())}`,
      "# HELP rateguard_http_requests_total Total HTTP requests handled.",
      "# TYPE rateguard_http_requests_total counter"
    ];

    for (const item of httpRequests.values()) {
      lines.push(`rateguard_http_requests_total${formatLabels(item.labels)} ${item.value}`);
    }

    lines.push(
      "# HELP rateguard_http_request_duration_seconds HTTP request duration in seconds.",
      "# TYPE rateguard_http_request_duration_seconds histogram"
    );
    for (const hist of httpDurations.values()) {
      for (const bucket of hist.buckets) {
        lines.push(
          `rateguard_http_request_duration_seconds_bucket${formatLabels({ ...hist.labels, le: bucket.le })} ${bucket.count}`
        );
      }
      lines.push(
        `rateguard_http_request_duration_seconds_bucket${formatLabels({ ...hist.labels, le: "+Inf" })} ${hist.count}`
      );
      lines.push(`rateguard_http_request_duration_seconds_sum${formatLabels(hist.labels)} ${hist.sum.toFixed(6)}`);
      lines.push(`rateguard_http_request_duration_seconds_count${formatLabels(hist.labels)} ${hist.count}`);
    }

    lines.push(
      "# HELP rateguard_decisions_total Total rate-limiting decisions.",
      "# TYPE rateguard_decisions_total counter"
    );
    for (const item of decisions.values()) {
      lines.push(`rateguard_decisions_total${formatLabels(item.labels)} ${item.value}`);
    }

    lines.push(
      "# HELP rateguard_redis_errors_total Total Redis errors encountered.",
      "# TYPE rateguard_redis_errors_total counter"
    );
    for (const item of redisErrors.values()) {
      lines.push(`rateguard_redis_errors_total${formatLabels(item.labels)} ${item.value}`);
    }

    return `${lines.join("\n")}\n`;
  }

  return Object.freeze({
    recordHttpRequest,
    recordDecision,
    recordRedisError,
    setRedisUp,
    getSnapshot,
    renderPrometheus
  });
}

module.exports = {
  createMetricsRegistry
};
