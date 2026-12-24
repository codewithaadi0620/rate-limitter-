const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const {
  consumeRateLimit,
  consumeFixedWindow,
  consumeSlidingWindow,
  consumeTokenBucket
} = require("../src/algorithms");

describe("algorithms", () => {
  it("fixedWindow uses cluster hash-tag key and returns normalized decision", async () => {
    let seenKey;
    const mockRedis = {
      async eval(script, { keys, arguments: args }) {
        seenKey = keys[0];
        assert.match(script, /redis\.call\("TIME"\)/);
        assert.deepEqual(args, ["60", "5"]);
        return [1, 2, 42];
      }
    };

    const res = await consumeFixedWindow({
      redisClient: mockRedis,
      identifier: "ip:127.0.0.1",
      limit: 5,
      windowSeconds: 60,
      keyPrefix: "rg"
    });

    assert.equal(seenKey, "rg:fw:{ip:127.0.0.1}");
    assert.deepEqual(res, {
      algorithm: "fixed-window",
      allowed: true,
      limit: 5,
      totalRequests: 2,
      remaining: 3,
      resetIn: 42,
      retryAfter: 0
    });
  });

  it("slidingWindow returns blocked decision with retryAfter when exceeded", async () => {
    const mockRedis = {
      async eval(script, { keys }) {
        assert.equal(keys[0], "ratelimit:sw:{key:abc}");
        assert.match(script, /prevWeight/);
        return [0, 6, 0, 17];
      }
    };

    const res = await consumeSlidingWindow({
      redisClient: mockRedis,
      identifier: "key:abc",
      limit: 5,
      windowSeconds: 60
    });

    assert.equal(res.allowed, false);
    assert.equal(res.remaining, 0);
    assert.equal(res.resetIn, 17);
    assert.equal(res.retryAfter, 17);
    assert.equal(res.algorithm, "sliding-window");
  });

  it("tokenBucket computes default refill rate and enforces burst capacity", async () => {
    let capturedArgs;
    const mockRedis = {
      async eval(script, { keys, arguments: args }) {
        assert.equal(keys[0], "ratelimit:tb:{key:pro}");
        capturedArgs = args;
        return [1, 9, 10, 0];
      }
    };

    const res = await consumeTokenBucket({
      redisClient: mockRedis,
      identifier: "key:pro",
      limit: 60,
      windowSeconds: 60,
      burstCapacity: 10
    });

    assert.deepEqual(capturedArgs, ["10", "1", "1"]);
    assert.equal(res.algorithm, "token-bucket");
    assert.equal(res.allowed, true);
    assert.equal(res.limit, 10);
    assert.equal(res.remaining, 9);
  });

  it("enforces command timeout when Redis hangs", async () => {
    const hangingRedis = {
      eval() {
        return new Promise(() => {});
      }
    };

    await assert.rejects(
      () =>
        consumeRateLimit({
          redisClient: hangingRedis,
          algorithm: "fixed-window",
          identifier: "ip:1.2.3.4",
          limit: 5,
          windowSeconds: 60,
          commandTimeoutMs: 50
        }),
      (err) => err.code === "REDIS_TIMEOUT"
    );
  });

  it("rejects invalid configurations and unsupported algorithms", async () => {
    const mockRedis = { eval: async () => [1, 1, 60] };
    await assert.rejects(
      () => consumeRateLimit({ redisClient: mockRedis, algorithm: "unknown", identifier: "a", limit: 1, windowSeconds: 1 }),
      /Unsupported rate-limit algorithm/
    );
    await assert.rejects(
      () => consumeFixedWindow({ redisClient: mockRedis, identifier: "", limit: 5, windowSeconds: 60 }),
      /Invalid fixed-window/
    );
    await assert.rejects(
      () => consumeSlidingWindow({ redisClient: mockRedis, identifier: "a", limit: 0, windowSeconds: 60 }),
      /Invalid sliding-window/
    );
    await assert.rejects(
      () => consumeTokenBucket({ redisClient: mockRedis, identifier: "a", limit: 5, windowSeconds: 0 }),
      /Invalid token-bucket/
    );
  });
});
