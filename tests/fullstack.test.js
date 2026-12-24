const { describe, it, beforeEach, afterEach } = require("node:test");
const assert = require("node:assert/strict");
const { createApp } = require("../src/app");
const { loadConfig } = require("../src/config/env");
const { createLogger } = require("../src/utils/logger");
const { createMetricsRegistry } = require("../src/utils/metrics");
const { createInMemoryPolicyStore, matchesPattern } = require("../src/repositories/policyStore");
const { runMigrations } = require("../src/config/migrate");

function createMockRedis() {
  const counters = new Map();
  return {
    async ping() {
      return "PONG";
    },
    async eval(script, { keys, arguments: args }) {
      const key = keys[0];
      const limit = Number(script.includes("prevWeight") ? args[1] : script.includes("HMGET") ? args[0] : args[1]);
      const current = (counters.get(key) || 0) + 1;
      counters.set(key, current);
      if (script.includes("prevWeight")) {
        return current > limit ? [0, current, 0, 30] : [1, current, limit - current, 30];
      }
      if (script.includes("HMGET")) {
        return current > limit ? [0, 0, 5, 5] : [1, limit - current, 5, 0];
      }
      return current > limit ? [0, current, 30] : [1, current, 30];
    }
  };
}

describe("full-stack dashboard, rules, audit, simulator, and migrations", () => {
  let baseUrl;
  let close;
  const adminHeaders = {
    "Content-Type": "application/json",
    Authorization: "Bearer admin-fullstack-secret-123"
  };

  beforeEach(async () => {
    const config = loadConfig({
      NODE_ENV: "production",
      REDIS_URL: "redis://127.0.0.1:6379",
      LOG_LEVEL: "silent",
      ADMIN_API_KEY: "admin-fullstack-secret-123",
      API_KEY_PEPPER: "pepper-fullstack-secret-456"
    });
    const app = createApp({
      redisClient: createMockRedis(),
      policyStore: createInMemoryPolicyStore({
        apiKeyPepper: config.apiKeyPepper,
        defaultPolicy: config.rateLimit
      }),
      config,
      logger: createLogger({ level: "silent" }),
      metrics: createMetricsRegistry()
    });
    const server = await new Promise((resolve) => {
      const s = app.listen(0, "127.0.0.1", () => resolve(s));
    });
    baseUrl = `http://127.0.0.1:${server.address().port}`;
    close = () => new Promise((resolve) => server.close(resolve));
  });

  afterEach(async () => {
    await close();
  });

  it("serves dashboard HTML, CSS, and JS with same-origin CSP while keeping API CSP strict", async () => {
    const htmlRes = await fetch(`${baseUrl}/`);
    assert.equal(htmlRes.status, 200);
    assert.match(htmlRes.headers.get("content-security-policy"), /script-src 'self'/);
    const html = await htmlRes.text();
    assert.match(html, /RateGuard/);

    const jsRes = await fetch(`${baseUrl}/app.js`);
    assert.equal(jsRes.status, 200);

    const cssRes = await fetch(`${baseUrl}/styles.css`);
    assert.equal(cssRes.status, 200);

    const apiRes = await fetch(`${baseUrl}/health`);
    assert.match(apiRes.headers.get("content-security-policy"), /default-src 'none'/);
  });

  it("supports policy CRUD, route rule matching precedence, overview, and audit log", async () => {
    // 1. Create a strict policy for POST /api/v1/resource (limit 2)
    const pRes = await fetch(`${baseUrl}/api/v1/admin/policies`, {
      method: "POST",
      headers: adminHeaders,
      body: JSON.stringify({
        name: "write-strict",
        algorithm: "sliding-window",
        limit: 2,
        windowSeconds: 60
      })
    });
    assert.equal(pRes.status, 201);
    const strictPolicy = (await pRes.json()).data;

    // 2. Patch policy limit to 1
    const patchRes = await fetch(`${baseUrl}/api/v1/admin/policies/${strictPolicy.id}`, {
      method: "PATCH",
      headers: adminHeaders,
      body: JSON.stringify({ limit: 1 })
    });
    assert.equal(patchRes.status, 200);
    assert.equal((await patchRes.json()).data.limit, 1);

    // 3. Add route rule matching POST /api/v1/resource
    const ruleRes = await fetch(`${baseUrl}/api/v1/admin/rules`, {
      method: "POST",
      headers: adminHeaders,
      body: JSON.stringify({
        method: "POST",
        pathPattern: "/api/v1/resource",
        policyId: strictPolicy.id,
        priority: 10
      })
    });
    assert.equal(ruleRes.status, 201);
    const rule = (await ruleRes.json()).data;

    // 4. First POST allowed (1/1), second POST blocked (429)
    const firstPost = await fetch(`${baseUrl}/api/v1/resource`, { method: "POST" });
    assert.equal(firstPost.status, 200);
    assert.equal((await firstPost.json()).policy.name, "write-strict");

    const secondPost = await fetch(`${baseUrl}/api/v1/resource`, { method: "POST" });
    assert.equal(secondPost.status, 429);

    // 5. Check overview snapshot reflects live decisions & counts
    const overviewRes = await fetch(`${baseUrl}/api/v1/admin/overview`, { headers: adminHeaders });
    assert.equal(overviewRes.status, 200);
    const overview = (await overviewRes.json()).data;
    assert.equal(overview.counts.routeRules, 1);
    assert.equal(overview.metrics.decisions.allowed, 1);
    assert.equal(overview.metrics.decisions.blocked, 1);
    assert.ok(overview.metrics.recentEvents.length >= 2);

    // 6. Verify audit log captured mutations
    const auditRes = await fetch(`${baseUrl}/api/v1/admin/audit`, { headers: adminHeaders });
    assert.equal(auditRes.status, 200);
    const actions = (await auditRes.json()).data.map((entry) => entry.action);
    assert.ok(actions.includes("policy.created"));
    assert.ok(actions.includes("policy.updated"));
    assert.ok(actions.includes("rule.created"));

    // 7. Delete rule and policy cleanly
    assert.equal(
      (await fetch(`${baseUrl}/api/v1/admin/rules/${rule.id}`, { method: "DELETE", headers: adminHeaders })).status,
      200
    );
    assert.equal(
      (await fetch(`${baseUrl}/api/v1/admin/policies/${strictPolicy.id}`, { method: "DELETE", headers: adminHeaders })).status,
      200
    );
  });

  it("executes live rate-limit simulations via POST /api/v1/admin/simulate", async () => {
    const res = await fetch(`${baseUrl}/api/v1/admin/simulate`, {
      method: "POST",
      headers: adminHeaders,
      body: JSON.stringify({
        algorithm: "token-bucket",
        limit: 3,
        windowSeconds: 60,
        requests: 5,
        mode: "concurrent",
        identifier: "test-sim"
      })
    });
    assert.equal(res.status, 200);
    const { data } = await res.json();
    assert.equal(data.summary.total, 5);
    assert.equal(data.summary.allowed, 3);
    assert.equal(data.summary.blocked, 2);
    assert.equal(data.results.length, 5);
  });

  it("matches wildcard route patterns accurately", () => {
    assert.equal(matchesPattern("/api/v1/resource", "/api/v1/resource"), true);
    assert.equal(matchesPattern("/api/v1/*", "/api/v1/resource"), true);
    assert.equal(matchesPattern("/api/v1/*", "/api/v2/resource"), false);
  });

  it("runs SQL migrations idempotently with a mock PostgreSQL pool", async () => {
    const applied = new Set();
    const mockClient = {
      async query(sql, params) {
        if (sql.startsWith("INSERT INTO schema_migrations")) {
          applied.add(params[0]);
        }
        return { rows: [] };
      },
      release() {}
    };
    const mockPool = {
      async query(sql) {
        if (sql.startsWith("SELECT filename")) {
          return { rows: Array.from(applied).map((filename) => ({ filename })) };
        }
        return { rows: [] };
      },
      async connect() {
        return mockClient;
      }
    };

    const first = await runMigrations({ pool: mockPool });
    assert.equal(first.applied.length, 2);
    assert.deepEqual(first.applied, ["001_init.sql", "002_route_rules_and_audit.sql"]);

    const second = await runMigrations({ pool: mockPool });
    assert.equal(second.applied.length, 0);
    assert.equal(second.skipped, 2);
  });
});
