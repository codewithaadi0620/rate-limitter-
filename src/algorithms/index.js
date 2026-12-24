const { consumeFixedWindow } = require("./fixedWindow");
const { consumeSlidingWindow } = require("./slidingWindow");
const { consumeTokenBucket } = require("./tokenBucket");

const ALGORITHMS = Object.freeze({
  "fixed-window": consumeFixedWindow,
  "sliding-window": consumeSlidingWindow,
  "token-bucket": consumeTokenBucket
});

async function consumeRateLimit(options) {
  const algorithm = (options?.algorithm || "fixed-window").trim().toLowerCase();
  const handler = ALGORITHMS[algorithm];
  if (!handler) {
    throw new Error(`Unsupported rate-limit algorithm: "${algorithm}"`);
  }
  return handler(options);
}

module.exports = {
  consumeRateLimit,
  consumeFixedWindow,
  consumeSlidingWindow,
  consumeTokenBucket,
  SUPPORTED_ALGORITHMS: Object.freeze(Object.keys(ALGORITHMS))
};
