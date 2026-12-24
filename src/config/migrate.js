const fs = require("node:fs");
const path = require("node:path");

const DEFAULT_MIGRATIONS_DIR = path.resolve(__dirname, "../../migrations");

async function runMigrations({ pool, migrationsDir = DEFAULT_MIGRATIONS_DIR, logger } = {}) {
  if (!pool) {
    throw new Error("PostgreSQL pool is required to run migrations");
  }

  await pool.query(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      filename VARCHAR(255) PRIMARY KEY,
      applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  const files = fs
    .readdirSync(migrationsDir)
    .filter((file) => file.endsWith(".sql"))
    .sort((a, b) => a.localeCompare(b));

  const { rows: appliedRows } = await pool.query("SELECT filename FROM schema_migrations");
  const appliedSet = new Set(appliedRows.map((row) => row.filename));
  const newlyApplied = [];

  for (const filename of files) {
    if (appliedSet.has(filename)) continue;

    const sql = fs.readFileSync(path.join(migrationsDir, filename), "utf8");
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      await client.query(sql);
      await client.query("INSERT INTO schema_migrations (filename) VALUES ($1)", [filename]);
      await client.query("COMMIT");
      newlyApplied.push(filename);
      logger?.info("Applied database migration", { filename });
    } catch (error) {
      await client.query("ROLLBACK").catch(() => {});
      throw new Error(`Migration "${filename}" failed: ${error.message}`);
    } finally {
      client.release();
    }
  }

  return { applied: newlyApplied, skipped: files.length - newlyApplied.length };
}

if (require.main === module) {
  require("dotenv").config();
  const { loadConfig } = require("./env");
  const { createLogger } = require("../utils/logger");
  const { createPostgresPool, closePostgresPool } = require("./database");

  (async () => {
    const config = loadConfig(process.env);
    const logger = createLogger({ level: config.logLevel });
    if (!config.databaseUrl) {
      throw new Error("DATABASE_URL is required to run migrations");
    }
    const pool = createPostgresPool({ databaseUrl: config.databaseUrl, logger });
    try {
      const result = await runMigrations({ pool, logger });
      logger.info("Migrations complete", result);
    } finally {
      await closePostgresPool(pool, logger);
    }
  })().catch((error) => {
    console.error("Migration error:", error.message);
    process.exit(1);
  });
}

module.exports = {
  runMigrations,
  DEFAULT_MIGRATIONS_DIR
};
