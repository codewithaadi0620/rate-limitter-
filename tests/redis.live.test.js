const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const { createRedisClient, closeRedisClient } = require("../src/config/redis");
const {
  consumeFixedWindow,
  consumeSlidingWindow,
  consumeTokenBucket
} = require("../src/algorithms");

const REDIS_URL = process.env.REDIS_URL || "redis://127.0.0.1:6379";
const REQUIRE_LIVE = process.env.REQUIRE_LIVE_REDIS === "1";

async function connectIfAvailable() {
  const client = createRedisClient({
    redisConfig: {
      url: REDIS_URL,
      connectTimeoutMs: 1000,
      maxReconnectRetries: 0
    }
  });
  try {
    await client.connect();
    await client.ping();
    return client;
  } catch (err) {
    await closeRedisClient(client);
    if (REQUIRE_LIVE) throw err;
    return null;
  }
}

describe("live Redis Lua algorithm tests", () => {
  it("runs fixed-window, sliding-window, and token-bucket atomically against Redis", async (t) => {
    const client = await connectIfAvailable();
    if (!client) {
      t.skip(`Redis not reachable at ${REDIS_URL}`);
      return;
    }

    const prefix = `rg_test_${Date.now()}`;
    try {
      // 1. Fixed window concurrent burst
      const fwResults = await Promise.all(
        Array.from({ length: 10 }, () =>
          consumeFixedWindow({
            redisClient: client,
            identifier: "burst-fw",
            limit: 5,
            windowSeconds: 60,
            keyPrefix: prefix
          })
        )
      );
      assert.equal(fwResults.filter((r) => r.allowed).length, 5);
      assert.equal(fwResults.filter((r) => !r.allowed).length, 5);

      // 2. Sliding window concurrent burst
      const swResults = await Promise.all(
        Array.from({ length: 10 }, () =>
          consumeSlidingWindow({
            redisClient: client,
            identifier: "burst-sw",
            limit: 4,
            windowSeconds: 60,
            keyPrefix: prefix
          })
        )
      );
      assert.equal(swResults.filter((r) => r.allowed).length, 4);
      assert.equal(swResults.filter((r) => !r.allowed).length, 6);

      // 3. Token bucket burst capacity
      const tbResults = await Promise.all(
        Array.from({ length: 8 }, () =>
          consumeTokenBucket({
            redisClient: client,
            identifier: "burst-tb",
            limit: 3,
            windowSeconds: 60,
            burstCapacity: 3,
            refillRatePerSec: 0.1,
            keyPrefix: prefix
          })
        )
      );
      assert.equal(tbResults.filter((r) => r.allowed).length, 3);
      assert.equal(tbResults.filter((r) => !r.allowed).length, 5);
    } finally {
      try {
        const keys = [];
        for await (const entry of client.scanIterator({ MATCH: `${prefix}:*`, COUNT: 100 })) {
          if (Array.isArray(entry)) {
            keys.push(...entry);
          } else if (entry) {
            keys.push(entry);
          }
        }
        if (keys.length > 0) await client.del(keys);
      } finally {
        await closeRedisClient(client);
      }
    }
  });
});
