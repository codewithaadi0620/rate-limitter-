const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const { loadConfig, parseTrustProxy } = require("../src/config/env");

describe("config/env", () => {
  it("loads valid defaults with minimal required env", () => {
    const cfg = loadConfig({ REDIS_URL: "redis://127.0.0.1:6379" });
    assert.equal(cfg.port, 3000);
    assert.equal(cfg.nodeEnv, "development");
    assert.equal(cfg.trustProxy, false);
    assert.equal(cfg.rateLimit.defaultAlgorithm, "fixed-window");
    assert.equal(cfg.rateLimit.failMode, "closed");
    assert.equal(cfg.redis.keyPrefix, "ratelimit");
  });

  it("rejects missing or invalid REDIS_URL", () => {
    assert.throws(() => loadConfig({}), /REDIS_URL is required/);
    assert.throws(() => loadConfig({ REDIS_URL: "http://localhost:6379" }), /Unsupported REDIS_URL protocol/);
    assert.throws(() => loadConfig({ REDIS_URL: "not-a-url" }), /Invalid REDIS_URL/);
  });

  it("rejects unsafe TRUST_PROXY=true and parses hop counts or CIDRs", () => {
    assert.throws(() => parseTrustProxy("true"), /unsafe/);
    assert.equal(parseTrustProxy("false"), false);
    assert.equal(parseTrustProxy("1"), 1);
    assert.deepEqual(parseTrustProxy("loopback, 10.0.0.0/8"), ["loopback", "10.0.0.0/8"]);
  });

  it("validates fail mode, algorithm, and production pepper requirements", () => {
    assert.throws(
      () => loadConfig({ REDIS_URL: "redis://127.0.0.1:6379", RATE_LIMIT_FAIL_MODE: "maybe" }),
      /RATE_LIMIT_FAIL_MODE/
    );
    assert.throws(
      () => loadConfig({ REDIS_URL: "redis://127.0.0.1:6379", RATE_LIMIT_DEFAULT_ALGORITHM: "leaky" }),
      /RATE_LIMIT_DEFAULT_ALGORITHM/
    );
    assert.throws(
      () => loadConfig({ REDIS_URL: "redis://127.0.0.1:6379", ADMIN_API_KEY: "short" }),
      /at least 16 characters/
    );
    assert.throws(
      () =>
        loadConfig({
          NODE_ENV: "production",
          REDIS_URL: "redis://127.0.0.1:6379",
          ADMIN_API_KEY: "super-strong-admin-key-12345"
        }),
      /API_KEY_PEPPER is required/
    );
  });

  it("accepts rediss:// TLS URLs and valid production secrets", () => {
    const cfg = loadConfig({
      NODE_ENV: "production",
      REDIS_URL: "rediss://redis.example.com:6380",
      DATABASE_URL: "postgresql://user:pass@db.example.com:5432/rateguard",
      ADMIN_API_KEY: "super-strong-admin-key-12345",
      API_KEY_PEPPER: "random-pepper-secret",
      RATE_LIMIT_DEFAULT_ALGORITHM: "token-bucket",
      RATE_LIMIT_FAIL_MODE: "open"
    });
    assert.equal(cfg.isProduction, true);
    assert.equal(cfg.rateLimit.defaultAlgorithm, "token-bucket");
    assert.equal(cfg.rateLimit.failMode, "open");
  });
});
