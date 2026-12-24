const crypto = require("node:crypto");

const KEY_PREFIX = "rg_live_";

function generateApiKey() {
  const shortId = crypto.randomBytes(4).toString("hex");
  const secret = crypto.randomBytes(24).toString("base64url");
  const rawKey = `${KEY_PREFIX}${shortId}_${secret}`;
  return {
    rawKey,
    prefix: `${KEY_PREFIX}${shortId}`
  };
}

function hashApiKey(rawKey, pepper = null) {
  if (typeof rawKey !== "string" || !rawKey.trim()) {
    throw new Error("API key must be a non-empty string");
  }
  if (pepper) {
    return crypto.createHmac("sha256", pepper).update(rawKey, "utf8").digest("hex");
  }
  return crypto.createHash("sha256").update(rawKey, "utf8").digest("hex");
}

function constantTimeEquals(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function extractApiKeyFromRequest(req) {
  const xApiKey = req.headers["x-api-key"];
  if (typeof xApiKey === "string" && xApiKey.trim()) {
    return xApiKey.trim();
  }

  const authHeader = req.headers.authorization;
  if (typeof authHeader === "string") {
    const match = authHeader.match(/^Bearer\s+(\S+)$/i);
    if (match) return match[1].trim();
  }

  return null;
}

module.exports = {
  KEY_PREFIX,
  generateApiKey,
  hashApiKey,
  constantTimeEquals,
  extractApiKeyFromRequest
};
