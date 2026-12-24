const { describe, it, beforeEach, afterEach } = require("node:test");
const assert = require("node:assert/strict");
const { createApp } = require("../src/app");
const { loadConfig } = require("../src/config/env");
const { createLogger } = require("../src/utils/logger");
const { createMetricsRegistry } = require("../src/utils/metrics");
const { createInMemoryPolicyStore } = require("../src/repositories/policyStore");

function createMockRedis() {
  const counters = new Map();
  let fail = false;

  return {
    setFail(value) {
      fail = value;
    },
    reset() {
      counters.clear();
      fail = false;
    },
    async ping() {
      if (fail) throw new Error("Connection lost");
      return "PONG";
    },
    async eval(script, { keys, arguments: args }) {
      if (fail) throw new Error("Connection lost");
      const key = keys[0];
      if (script.includes("prevWeight")) {
        const limit = Number(args[1]);
        const current = (counters.get(key) || 0) + 1;
        counters.set(key, current);
        if (current > limit) return [0, current, 0, 30];
        return [1, current, limit - current, 30];
      }
      if (script.includes("HMGET")) {
        const capacity = Number(args[0]);
        const current = (counters.get(key) || 0) + 1;
        counters.set(key, current);
        if (current > capacity) return [0, 0, 5, 5];
        return [1, capacity - current, 5, 0];
      }
      const limit = Number(args[1]);
      const current = (counters.get(key) || 0) + 1;
      counters.set(key, current);
      if (current > limit) return [0, current, 45];
      return [1, current, 45];
    }
  };
}

async function startTestApp(envOverrides = {}) {
  const config = loadConfig({
    NODE_ENV: "production",
    REDIS_URL: "redis://127.0.0.1:6379",
    LOG_LEVEL: "silent",
    API_KEY_PEPPER: "test-pepper-value-123456",
    ...envOverrides
  });
  const logger = createLogger({ level: "silent" });
  const metrics = createMetricsRegistry();
  const redisClient = createMockRedis();
  const policyStore = createInMemoryPolicyStore({
    apiKeyPepper: config.apiKeyPepper,
    defaultPolicy: config.rateLimit,
    cacheTtlMs: config.policyCacheTtlMs
  });

  const app = createApp({ redisClient, policyStore, config, logger, metrics });
  const server = await new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  return {
    baseUrl,
    redisClient,
    policyStore,
    close: () => new Promise((resolve) => server.close(resolve))
  };
}

describe("HTTP integration tests", () => {
  let ctx;

  beforeEach(async () => {
    ctx = await startTestApp({
      ADMIN_API_KEY: "admin-secret-key-1234567890",
      METRICS_AUTH_TOKEN: "metrics-secret-token"
    });
  });

  afterEach(async () => {
    await ctx.close();
  });

  it("serves liveness, readiness, security headers, and request IDs", async () => {
    const live = await fetch(`${ctx.baseUrl}/livez`, {
      headers: { "X-Request-Id": "custom-req-42" }
    });
    assert.equal(live.status, 200);
    assert.equal(live.headers.get("x-request-id"), "custom-req-42");
    assert.equal(live.headers.get("x-powered-by"), null);
    assert.equal(live.headers.get("x-content-type-options"), "nosniff");
    assert.equal(live.headers.get("x-frame-options"), "DENY");
    assert.ok(live.headers.get("strict-transport-security"));

    const ready = await fetch(`${ctx.baseUrl}/readyz`);
    assert.equal(ready.status, 200);
    const body = await ready.json();
    assert.equal(body.redis, "PONG");

    ctx.redisClient.setFail(true);
    const down = await fetch(`${ctx.baseUrl}/readyz`);
    assert.equal(down.status, 503);
  });

  it("enforces limits with both legacy and standardized RateLimit headers", async () => {
    for (let i = 1; i <= 5; i++) {
      const res = await fetch(`${ctx.baseUrl}/api/limited`);
      assert.equal(res.status, 200);
      assert.equal(res.headers.get("x-ratelimit-limit"), "5");
      assert.equal(res.headers.get("x-ratelimit-remaining"), String(5 - i));
      assert.equal(res.headers.get("ratelimit-limit"), "5");
      assert.equal(res.headers.get("ratelimit-remaining"), String(5 - i));
      assert.equal(res.headers.get("ratelimit-policy"), "5;w=60");
    }

    const blocked = await fetch(`${ctx.baseUrl}/api/limited`);
    assert.equal(blocked.status, 429);
    assert.equal(blocked.headers.get("retry-after"), "45");
    const json = await blocked.json();
    assert.equal(json.success, false);
    assert.equal(json.remaining, 0);
    assert.equal(json.message, "Too many requests");
  });

  it("fails closed (503) by default and fails open (200) when configured", async () => {
    ctx.redisClient.setFail(true);
    const closedRes = await fetch(`${ctx.baseUrl}/api/limited`);
    assert.equal(closedRes.status, 503);

    const openCtx = await startTestApp({ RATE_LIMIT_FAIL_MODE: "open" });
    try {
      openCtx.redisClient.setFail(true);
      const openRes = await fetch(`${openCtx.baseUrl}/api/limited`);
      assert.equal(openRes.status, 200);
      assert.equal(openRes.headers.get("x-ratelimit-status"), "degraded");
    } finally {
      await openCtx.close();
    }
  });

  it("supports admin policy + API key lifecycle and key revocation", async () => {
    const unauth = await fetch(`${ctx.baseUrl}/api/v1/admin/keys`);
    assert.equal(unauth.status, 401);

    const adminHeaders = {
      "Content-Type": "application/json",
      Authorization: "Bearer admin-secret-key-1234567890"
    };

    const createPolicyRes = await fetch(`${ctx.baseUrl}/api/v1/admin/policies`, {
      method: "POST",
      headers: adminHeaders,
      body: JSON.stringify({
        name: "starter",
        algorithm: "sliding-window",
        limit: 2,
        windowSeconds: 60
      })
    });
    assert.equal(createPolicyRes.status, 201);
    const policy = (await createPolicyRes.json()).data;

    const createKeyRes = await fetch(`${ctx.baseUrl}/api/v1/admin/keys`, {
      method: "POST",
      headers: adminHeaders,
      body: JSON.stringify({
        name: "test-client",
        ownerEmail: "dev@example.com",
        policyId: policy.id
      })
    });
    assert.equal(createKeyRes.status, 201);
    const { apiKey, data: keyRecord } = await createKeyRes.json();
    assert.ok(apiKey.startsWith("rg_live_"));

    const statusRes = await fetch(`${ctx.baseUrl}/api/v1/status`, {
      headers: { "X-API-Key": apiKey }
    });
    assert.equal(statusRes.status, 200);
    const statusJson = await statusRes.json();
    assert.equal(statusJson.policy.name, "starter");

    assert.equal((await fetch(`${ctx.baseUrl}/api/v1/resource`, { headers: { "X-API-Key": apiKey } })).status, 200);
    assert.equal((await fetch(`${ctx.baseUrl}/api/v1/resource`, { headers: { "X-API-Key": apiKey } })).status, 200);
    assert.equal((await fetch(`${ctx.baseUrl}/api/v1/resource`, { headers: { "X-API-Key": apiKey } })).status, 429);

    const revokeRes = await fetch(`${ctx.baseUrl}/api/v1/admin/keys/${keyRecord.id}`, {
      method: "DELETE",
      headers: adminHeaders
    });
    assert.equal(revokeRes.status, 200);

    const revokedUse = await fetch(`${ctx.baseUrl}/api/v1/resource`, {
      headers: { "X-API-Key": apiKey }
    });
    assert.equal(revokedUse.status, 401);
  });

  it("disables admin API when ADMIN_API_KEY is unset and protects /metrics", async () => {
    const noAdmin = await startTestApp({ ADMIN_API_KEY: "" });
    try {
      const res = await fetch(`${noAdmin.baseUrl}/api/v1/admin/keys`);
      assert.equal(res.status, 404);
    } finally {
      await noAdmin.close();
    }

    assert.equal((await fetch(`${ctx.baseUrl}/metrics`)).status, 401);
    const metricsRes = await fetch(`${ctx.baseUrl}/metrics`, {
      headers: { Authorization: "Bearer metrics-secret-token" }
    });
    assert.equal(metricsRes.status, 200);
    const text = await metricsRes.text();
    assert.match(text, /rateguard_http_requests_total/);
    assert.match(text, /rateguard_decisions_total/);
  });

  it("handles malformed JSON (400) and unknown routes (404) safely", async () => {
    const badJson = await fetch(`${ctx.baseUrl}/api/v1/admin/policies`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer admin-secret-key-1234567890"
      },
      body: "{bad"
    });
    assert.equal(badJson.status, 400);
    assert.equal((await badJson.json()).message, "Invalid JSON payload");

    const notFound = await fetch(`${ctx.baseUrl}/does-not-exist`);
    assert.equal(notFound.status, 404);
  });
});
