const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const {
  generateApiKey,
  hashApiKey,
  constantTimeEquals,
  extractApiKeyFromRequest
} = require("../src/utils/apiKey");
const { sanitizeValue } = require("../src/utils/logger");

describe("utils/apiKey & logger sanitization", () => {
  it("generates unique prefixed keys and deterministic hashes", () => {
    const a = generateApiKey();
    const b = generateApiKey();
    assert.match(a.rawKey, /^rg_live_[0-9a-f]{8}_[A-Za-z0-9_-]+$/);
    assert.notEqual(a.rawKey, b.rawKey);
    assert.ok(a.rawKey.startsWith(a.prefix));

    assert.equal(hashApiKey(a.rawKey), hashApiKey(a.rawKey));
    assert.notEqual(hashApiKey(a.rawKey), hashApiKey(a.rawKey, "pepper-1"));
    assert.notEqual(hashApiKey(a.rawKey, "pepper-1"), hashApiKey(a.rawKey, "pepper-2"));
  });

  it("compares strings in constant time safely", () => {
    assert.equal(constantTimeEquals("secret123", "secret123"), true);
    assert.equal(constantTimeEquals("secret123", "secret124"), false);
    assert.equal(constantTimeEquals("short", "much-longer"), false);
    assert.equal(constantTimeEquals(null, "abc"), false);
  });

  it("extracts API key from X-API-Key or Authorization Bearer", () => {
    assert.equal(extractApiKeyFromRequest({ headers: { "x-api-key": "abc" } }), "abc");
    assert.equal(extractApiKeyFromRequest({ headers: { authorization: "Bearer xyz" } }), "xyz");
    assert.equal(extractApiKeyFromRequest({ headers: {} }), null);
  });

  it("redacts sensitive fields in structured logs", () => {
    const sanitized = sanitizeValue({
      requestId: "req-1",
      authorization: "Bearer secret",
      apiKey: "rg_live_secret",
      nested: {
        token: "tok",
        ok: "visible"
      }
    });
    assert.equal(sanitized.requestId, "req-1");
    assert.equal(sanitized.authorization, "[REDACTED]");
    assert.equal(sanitized.apiKey, "[REDACTED]");
    assert.equal(sanitized.nested.token, "[REDACTED]");
    assert.equal(sanitized.nested.ok, "visible");
  });
});
