const crypto = require("node:crypto");
const { generateApiKey, hashApiKey } = require("../utils/apiKey");

const MAX_AUDIT_LOGS = 200;

function createTtlCache(ttlMs = 30000) {
  const map = new Map();

  return {
    get(key) {
      if (ttlMs <= 0) return undefined;
      const entry = map.get(key);
      if (!entry) return undefined;
      if (Date.now() > entry.expiresAt) {
        map.delete(key);
        return undefined;
      }
      return entry.value;
    },
    set(key, value) {
      if (ttlMs <= 0) return;
      map.set(key, { value, expiresAt: Date.now() + ttlMs });
    },
    delete(key) {
      map.delete(key);
    },
    clear() {
      map.clear();
    }
  };
}

function normalizePolicy(row) {
  if (!row) return null;
  return {
    id: row.id,
    name: row.name,
    algorithm: row.algorithm,
    limit: Number(row.limit_count ?? row.limit),
    windowSeconds: Number(row.window_seconds ?? row.windowSeconds),
    burstCapacity:
      row.burst_capacity !== null && row.burst_capacity !== undefined
        ? Number(row.burst_capacity)
        : row.burstCapacity ?? null,
    refillRatePerSec:
      row.refill_rate_per_sec !== null && row.refill_rate_per_sec !== undefined
        ? Number(row.refill_rate_per_sec)
        : row.refillRatePerSec ?? null,
    failMode: row.fail_mode ?? row.failMode ?? null,
    isActive: row.is_active ?? row.isActive ?? true,
    createdAt: row.created_at ?? row.createdAt ?? null
  };
}

function normalizeRouteRule(row) {
  if (!row) return null;
  return {
    id: row.id,
    method: String(row.method || "*").toUpperCase(),
    pathPattern: row.path_pattern ?? row.pathPattern,
    policyId: row.policy_id ?? row.policyId,
    policyName: row.policy_name ?? row.policyName ?? null,
    priority: Number(row.priority ?? 100),
    isActive: row.is_active ?? row.isActive ?? true,
    createdAt: row.created_at ?? row.createdAt ?? null
  };
}

function matchesPattern(pathPattern, actualPath) {
  if (!pathPattern || !actualPath) return false;
  if (pathPattern === actualPath) return true;
  if (pathPattern.endsWith("*")) {
    const prefix = pathPattern.slice(0, -1);
    return actualPath.startsWith(prefix);
  }
  return false;
}

function selectMatchingRule(rules, method, actualPath) {
  const normalizedMethod = String(method || "GET").toUpperCase();
  const sorted = [...rules]
    .filter((r) => r.isActive)
    .sort((a, b) => a.priority - b.priority);

  for (const rule of sorted) {
    if (rule.method !== "*" && rule.method !== normalizedMethod) continue;
    if (matchesPattern(rule.pathPattern, actualPath)) {
      return rule;
    }
  }
  return null;
}

function createInMemoryPolicyStore({ apiKeyPepper = null, defaultPolicy, cacheTtlMs = 30000 } = {}) {
  const policies = new Map();
  const keysByHash = new Map();
  const keysById = new Map();
  const routeRules = new Map();
  const auditLogs = [];
  const cache = createTtlCache(cacheTtlMs);

  const fallbackPolicy = normalizePolicy({
    id: "default",
    name: "default",
    algorithm: defaultPolicy?.defaultAlgorithm || "fixed-window",
    limit: defaultPolicy?.defaultLimit || 5,
    windowSeconds: defaultPolicy?.defaultWindowSeconds || 60,
    burstCapacity: null,
    refillRatePerSec: null,
    failMode: defaultPolicy?.failMode || "closed",
    isActive: true,
    createdAt: new Date().toISOString()
  });
  policies.set(fallbackPolicy.id, fallbackPolicy);

  return {
    backend: "memory",
    async ping() {
      return true;
    },
    async listPolicies() {
      return Array.from(policies.values()).filter((p) => p.isActive);
    },
    async getPolicyById(id) {
      const policy = policies.get(id);
      return policy && policy.isActive ? policy : null;
    },
    async createPolicy({
      name,
      algorithm = "fixed-window",
      limit,
      windowSeconds,
      burstCapacity = null,
      refillRatePerSec = null,
      failMode = null
    }) {
      for (const existing of policies.values()) {
        if (existing.isActive && existing.name.toLowerCase() === name.toLowerCase()) {
          const err = new Error(`Policy "${name}" already exists`);
          err.statusCode = 409;
          throw err;
        }
      }

      const id = crypto.randomUUID();
      const policy = normalizePolicy({
        id,
        name,
        algorithm,
        limit,
        windowSeconds,
        burstCapacity,
        refillRatePerSec,
        failMode,
        isActive: true,
        createdAt: new Date().toISOString()
      });
      policies.set(id, policy);
      cache.clear();
      return policy;
    },
    async updatePolicy(id, patch = {}) {
      const existing = policies.get(id);
      if (!existing || !existing.isActive) return null;

      const updated = normalizePolicy({
        ...existing,
        algorithm: patch.algorithm ?? existing.algorithm,
        limit: patch.limit ?? existing.limit,
        windowSeconds: patch.windowSeconds ?? existing.windowSeconds,
        burstCapacity: patch.burstCapacity !== undefined ? patch.burstCapacity : existing.burstCapacity,
        refillRatePerSec:
          patch.refillRatePerSec !== undefined ? patch.refillRatePerSec : existing.refillRatePerSec,
        failMode: patch.failMode !== undefined ? patch.failMode : existing.failMode
      });
      policies.set(id, updated);
      cache.clear();
      return updated;
    },
    async deletePolicy(id) {
      if (id === "default") {
        const err = new Error('The "default" policy cannot be deleted');
        err.statusCode = 400;
        throw err;
      }
      const existing = policies.get(id);
      if (!existing || !existing.isActive) return false;

      for (const key of keysById.values()) {
        if (key.isActive && key.policyId === id) {
          const err = new Error("Cannot delete policy while active API keys reference it");
          err.statusCode = 409;
          throw err;
        }
      }

      existing.isActive = false;
      for (const [ruleId, rule] of routeRules.entries()) {
        if (rule.policyId === id) routeRules.delete(ruleId);
      }
      cache.clear();
      return true;
    },
    async listRouteRules() {
      return Array.from(routeRules.values())
        .filter((r) => r.isActive)
        .sort((a, b) => a.priority - b.priority)
        .map((r) => ({ ...r, policyName: policies.get(r.policyId)?.name || null }));
    },
    async createRouteRule({ method = "*", pathPattern, policyId, priority = 100 }) {
      const policy = policies.get(policyId);
      if (!policy || !policy.isActive) {
        const err = new Error(`Policy "${policyId}" not found`);
        err.statusCode = 404;
        throw err;
      }

      const normMethod = String(method).toUpperCase();
      for (const existing of routeRules.values()) {
        if (existing.isActive && existing.method === normMethod && existing.pathPattern === pathPattern) {
          const err = new Error(`Route rule for ${normMethod} ${pathPattern} already exists`);
          err.statusCode = 409;
          throw err;
        }
      }

      const rule = normalizeRouteRule({
        id: crypto.randomUUID(),
        method: normMethod,
        pathPattern,
        policyId,
        policyName: policy.name,
        priority,
        isActive: true,
        createdAt: new Date().toISOString()
      });
      routeRules.set(rule.id, rule);
      return rule;
    },
    async deleteRouteRule(id) {
      const existing = routeRules.get(id);
      if (!existing || !existing.isActive) return false;
      routeRules.delete(id);
      return true;
    },
    async matchRouteRule(method, actualPath) {
      const rule = selectMatchingRule(routeRules.values(), method, actualPath);
      if (!rule) return null;
      const policy = policies.get(rule.policyId);
      if (!policy || !policy.isActive) return null;
      return { rule, policy };
    },
    async listApiKeys() {
      return Array.from(keysById.values())
        .sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)))
        .map((record) => ({
          id: record.id,
          prefix: record.prefix,
          name: record.name,
          ownerEmail: record.ownerEmail,
          policyId: record.policyId,
          policyName: policies.get(record.policyId)?.name || null,
          isActive: record.isActive,
          expiresAt: record.expiresAt,
          createdAt: record.createdAt,
          revokedAt: record.revokedAt
        }));
    },
    async createApiKey({ name, ownerEmail = null, policyId = "default", expiresAt = null }) {
      const policy = policies.get(policyId);
      if (!policy || !policy.isActive) {
        const err = new Error(`Policy "${policyId}" not found`);
        err.statusCode = 404;
        throw err;
      }

      const { rawKey, prefix } = generateApiKey();
      const keyHash = hashApiKey(rawKey, apiKeyPepper);
      const id = crypto.randomUUID();
      const record = {
        id,
        prefix,
        keyHash,
        name,
        ownerEmail,
        policyId,
        isActive: true,
        expiresAt: expiresAt ? new Date(expiresAt).toISOString() : null,
        createdAt: new Date().toISOString(),
        revokedAt: null
      };

      keysByHash.set(keyHash, record);
      keysById.set(id, record);
      cache.delete(keyHash);

      return {
        apiKey: rawKey,
        record: {
          id: record.id,
          prefix: record.prefix,
          name: record.name,
          ownerEmail: record.ownerEmail,
          policyId: record.policyId,
          policyName: policy.name,
          policy,
          isActive: record.isActive,
          expiresAt: record.expiresAt,
          createdAt: record.createdAt
        }
      };
    },
    async resolveApiKey(rawKey) {
      const keyHash = hashApiKey(rawKey, apiKeyPepper);
      const cached = cache.get(keyHash);
      if (cached !== undefined) return cached;

      const record = keysByHash.get(keyHash);
      if (!record || !record.isActive || record.revokedAt) {
        cache.set(keyHash, null);
        return null;
      }
      if (record.expiresAt && new Date(record.expiresAt).getTime() <= Date.now()) {
        cache.set(keyHash, null);
        return null;
      }

      const policy = policies.get(record.policyId);
      if (!policy || !policy.isActive) {
        return null;
      }

      const resolved = {
        id: record.id,
        prefix: record.prefix,
        name: record.name,
        ownerEmail: record.ownerEmail,
        policy
      };
      cache.set(keyHash, resolved);
      return resolved;
    },
    async revokeApiKey(id) {
      const record = keysById.get(id);
      if (!record || !record.isActive) return false;
      record.isActive = false;
      record.revokedAt = new Date().toISOString();
      cache.delete(record.keyHash);
      return true;
    },
    async recordAudit({ actor = "admin", action, targetType, targetId = null, metadata = {}, requestId = null }) {
      const entry = {
        id: crypto.randomUUID(),
        actor,
        action,
        targetType,
        targetId,
        metadata,
        requestId,
        createdAt: new Date().toISOString()
      };
      auditLogs.unshift(entry);
      if (auditLogs.length > MAX_AUDIT_LOGS) {
        auditLogs.length = MAX_AUDIT_LOGS;
      }
      return entry;
    },
    async listAuditLogs(limit = 50) {
      return auditLogs.slice(0, Math.min(Math.max(1, Number(limit) || 50), MAX_AUDIT_LOGS));
    }
  };
}

function createPostgresPolicyStore({ pool, apiKeyPepper = null, cacheTtlMs = 30000 }) {
  const cache = createTtlCache(cacheTtlMs);
  const rulesCacheKey = "__active_route_rules__";

  return {
    backend: "postgres",
    async ping() {
      await pool.query("SELECT 1");
      return true;
    },
    async listPolicies() {
      const { rows } = await pool.query(
        "SELECT * FROM rate_limit_policies WHERE is_active = TRUE ORDER BY created_at ASC"
      );
      return rows.map(normalizePolicy);
    },
    async getPolicyById(id) {
      const { rows } = await pool.query(
        "SELECT * FROM rate_limit_policies WHERE id = $1 AND is_active = TRUE LIMIT 1",
        [id]
      );
      return normalizePolicy(rows[0]);
    },
    async createPolicy({
      name,
      algorithm = "fixed-window",
      limit,
      windowSeconds,
      burstCapacity = null,
      refillRatePerSec = null,
      failMode = null
    }) {
      try {
        const { rows } = await pool.query(
          `INSERT INTO rate_limit_policies
            (name, algorithm, limit_count, window_seconds, burst_capacity, refill_rate_per_sec, fail_mode)
           VALUES ($1, $2, $3, $4, $5, $6, $7)
           RETURNING *`,
          [name, algorithm, limit, windowSeconds, burstCapacity, refillRatePerSec, failMode]
        );
        cache.clear();
        return normalizePolicy(rows[0]);
      } catch (error) {
        if (error.code === "23505") {
          const err = new Error(`Policy "${name}" already exists`);
          err.statusCode = 409;
          throw err;
        }
        throw error;
      }
    },
    async updatePolicy(id, patch = {}) {
      const existing = await this.getPolicyById(id);
      if (!existing) return null;

      const { rows } = await pool.query(
        `UPDATE rate_limit_policies
         SET algorithm = $2,
             limit_count = $3,
             window_seconds = $4,
             burst_capacity = $5,
             refill_rate_per_sec = $6,
             fail_mode = $7,
             updated_at = NOW()
         WHERE id = $1 AND is_active = TRUE
         RETURNING *`,
        [
          id,
          patch.algorithm ?? existing.algorithm,
          patch.limit ?? existing.limit,
          patch.windowSeconds ?? existing.windowSeconds,
          patch.burstCapacity !== undefined ? patch.burstCapacity : existing.burstCapacity,
          patch.refillRatePerSec !== undefined ? patch.refillRatePerSec : existing.refillRatePerSec,
          patch.failMode !== undefined ? patch.failMode : existing.failMode
        ]
      );
      cache.clear();
      return normalizePolicy(rows[0]);
    },
    async deletePolicy(id) {
      const { rows: activeKeys } = await pool.query(
        "SELECT 1 FROM api_keys WHERE policy_id = $1 AND is_active = TRUE LIMIT 1",
        [id]
      );
      if (activeKeys.length > 0) {
        const err = new Error("Cannot delete policy while active API keys reference it");
        err.statusCode = 409;
        throw err;
      }
      const { rowCount } = await pool.query(
        "UPDATE rate_limit_policies SET is_active = FALSE, updated_at = NOW() WHERE id = $1 AND is_active = TRUE",
        [id]
      );
      cache.clear();
      return rowCount > 0;
    },
    async listRouteRules() {
      const { rows } = await pool.query(
        `SELECT r.*, p.name AS policy_name
         FROM rate_limit_route_rules r
         JOIN rate_limit_policies p ON p.id = r.policy_id
         WHERE r.is_active = TRUE AND p.is_active = TRUE
         ORDER BY r.priority ASC, r.created_at ASC`
      );
      return rows.map(normalizeRouteRule);
    },
    async createRouteRule({ method = "*", pathPattern, policyId, priority = 100 }) {
      const policy = await this.getPolicyById(policyId);
      if (!policy) {
        const err = new Error(`Policy "${policyId}" not found`);
        err.statusCode = 404;
        throw err;
      }
      try {
        const { rows } = await pool.query(
          `INSERT INTO rate_limit_route_rules (method, path_pattern, policy_id, priority)
           VALUES ($1, $2, $3, $4)
           RETURNING *`,
          [String(method).toUpperCase(), pathPattern, policyId, priority]
        );
        cache.delete(rulesCacheKey);
        return normalizeRouteRule({ ...rows[0], policy_name: policy.name });
      } catch (error) {
        if (error.code === "23505") {
          const err = new Error(`Route rule for ${String(method).toUpperCase()} ${pathPattern} already exists`);
          err.statusCode = 409;
          throw err;
        }
        throw error;
      }
    },
    async deleteRouteRule(id) {
      const { rowCount } = await pool.query("DELETE FROM rate_limit_route_rules WHERE id = $1", [id]);
      cache.delete(rulesCacheKey);
      return rowCount > 0;
    },
    async matchRouteRule(method, actualPath) {
      let rules = cache.get(rulesCacheKey);
      if (rules === undefined) {
        const { rows } = await pool.query(
          `SELECT r.id, r.method, r.path_pattern, r.priority, r.is_active,
                  p.id AS p_id, p.name AS p_name, p.algorithm, p.limit_count, p.window_seconds,
                  p.burst_capacity, p.refill_rate_per_sec, p.fail_mode, p.is_active AS p_active
           FROM rate_limit_route_rules r
           JOIN rate_limit_policies p ON p.id = r.policy_id
           WHERE r.is_active = TRUE AND p.is_active = TRUE
           ORDER BY r.priority ASC`
        );
        rules = rows.map((row) => ({
          rule: normalizeRouteRule(row),
          policy: normalizePolicy({
            id: row.p_id,
            name: row.p_name,
            algorithm: row.algorithm,
            limit_count: row.limit_count,
            window_seconds: row.window_seconds,
            burst_capacity: row.burst_capacity,
            refill_rate_per_sec: row.refill_rate_per_sec,
            fail_mode: row.fail_mode,
            is_active: row.p_active
          })
        }));
        cache.set(rulesCacheKey, rules);
      }

      const matchedRule = selectMatchingRule(
        rules.map((item) => item.rule),
        method,
        actualPath
      );
      if (!matchedRule) return null;
      return rules.find((item) => item.rule.id === matchedRule.id) || null;
    },
    async listApiKeys() {
      const { rows } = await pool.query(
        `SELECT k.id, k.key_prefix, k.name, k.owner_email, k.policy_id, p.name AS policy_name,
                k.is_active, k.expires_at, k.created_at, k.revoked_at, k.last_used_at
         FROM api_keys k
         LEFT JOIN rate_limit_policies p ON p.id = k.policy_id
         ORDER BY k.created_at DESC`
      );
      return rows.map((row) => ({
        id: row.id,
        prefix: row.key_prefix,
        name: row.name,
        ownerEmail: row.owner_email,
        policyId: row.policy_id,
        policyName: row.policy_name || null,
        isActive: row.is_active,
        expiresAt: row.expires_at,
        createdAt: row.created_at,
        revokedAt: row.revoked_at,
        lastUsedAt: row.last_used_at
      }));
    },
    async createApiKey({ name, ownerEmail = null, policyId, expiresAt = null }) {
      const policy = await this.getPolicyById(policyId);
      if (!policy) {
        const err = new Error(`Policy "${policyId}" not found`);
        err.statusCode = 404;
        throw err;
      }

      const { rawKey, prefix } = generateApiKey();
      const keyHash = hashApiKey(rawKey, apiKeyPepper);

      const { rows } = await pool.query(
        `INSERT INTO api_keys (key_prefix, key_hash, name, owner_email, policy_id, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6)
         RETURNING id, key_prefix, name, owner_email, policy_id, is_active, expires_at, created_at`,
        [prefix, keyHash, name, ownerEmail, policyId, expiresAt]
      );
      const row = rows[0];
      cache.delete(keyHash);

      return {
        apiKey: rawKey,
        record: {
          id: row.id,
          prefix: row.key_prefix,
          name: row.name,
          ownerEmail: row.owner_email,
          policyId: row.policy_id,
          policyName: policy.name,
          policy,
          isActive: row.is_active,
          expiresAt: row.expires_at,
          createdAt: row.created_at
        }
      };
    },
    async resolveApiKey(rawKey) {
      const keyHash = hashApiKey(rawKey, apiKeyPepper);
      const cached = cache.get(keyHash);
      if (cached !== undefined) return cached;

      const { rows } = await pool.query(
        `SELECT k.id, k.key_prefix, k.name, k.owner_email, k.is_active, k.expires_at, k.revoked_at,
                p.id AS p_id, p.name AS p_name, p.algorithm, p.limit_count, p.window_seconds,
                p.burst_capacity, p.refill_rate_per_sec, p.fail_mode, p.is_active AS p_active
         FROM api_keys k
         JOIN rate_limit_policies p ON p.id = k.policy_id
         WHERE k.key_hash = $1
         LIMIT 1`,
        [keyHash]
      );

      const row = rows[0];
      if (!row || !row.is_active || row.revoked_at || !row.p_active) {
        cache.set(keyHash, null);
        return null;
      }
      if (row.expires_at && new Date(row.expires_at).getTime() <= Date.now()) {
        cache.set(keyHash, null);
        return null;
      }

      const resolved = {
        id: row.id,
        prefix: row.key_prefix,
        name: row.name,
        ownerEmail: row.owner_email,
        policy: normalizePolicy({
          id: row.p_id,
          name: row.p_name,
          algorithm: row.algorithm,
          limit_count: row.limit_count,
          window_seconds: row.window_seconds,
          burst_capacity: row.burst_capacity,
          refill_rate_per_sec: row.refill_rate_per_sec,
          fail_mode: row.fail_mode,
          is_active: row.p_active
        })
      };

      cache.set(keyHash, resolved);
      pool.query("UPDATE api_keys SET last_used_at = NOW() WHERE id = $1", [row.id]).catch(() => {});

      return resolved;
    },
    async revokeApiKey(id) {
      const { rows } = await pool.query(
        `UPDATE api_keys
         SET is_active = FALSE, revoked_at = NOW()
         WHERE id = $1 AND revoked_at IS NULL
         RETURNING key_hash`,
        [id]
      );
      if (rows.length === 0) return false;
      cache.delete(rows[0].key_hash);
      return true;
    },
    async recordAudit({ actor = "admin", action, targetType, targetId = null, metadata = {}, requestId = null }) {
      const { rows } = await pool.query(
        `INSERT INTO audit_logs (actor, action, target_type, target_id, metadata, request_id)
         VALUES ($1, $2, $3, $4, $5::jsonb, $6)
         RETURNING id, actor, action, target_type, target_id, metadata, request_id, created_at`,
        [actor, action, targetType, targetId, JSON.stringify(metadata || {}), requestId]
      );
      const row = rows[0];
      return {
        id: row.id,
        actor: row.actor,
        action: row.action,
        targetType: row.target_type,
        targetId: row.target_id,
        metadata: row.metadata,
        requestId: row.request_id,
        createdAt: row.created_at
      };
    },
    async listAuditLogs(limit = 50) {
      const safeLimit = Math.min(Math.max(1, Number(limit) || 50), MAX_AUDIT_LOGS);
      const { rows } = await pool.query(
        `SELECT id, actor, action, target_type, target_id, metadata, request_id, created_at
         FROM audit_logs
         ORDER BY created_at DESC
         LIMIT $1`,
        [safeLimit]
      );
      return rows.map((row) => ({
        id: row.id,
        actor: row.actor,
        action: row.action,
        targetType: row.target_type,
        targetId: row.target_id,
        metadata: row.metadata,
        requestId: row.request_id,
        createdAt: row.created_at
      }));
    }
  };
}

module.exports = {
  createInMemoryPolicyStore,
  createPostgresPolicyStore,
  matchesPattern,
  selectMatchingRule
};
