function createPostgresPool({ databaseUrl, logger } = {}) {
  if (!databaseUrl) return null;

  let pg;
  try {
    pg = require("pg");
  } catch (error) {
    throw new Error(
      'PostgreSQL driver "pg" is not installed. Run "npm install pg" or unset DATABASE_URL.'
    );
  }

  const pool = new pg.Pool({
    connectionString: databaseUrl,
    max: 10,
    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 5000
  });

  pool.on("error", (error) => {
    logger?.error("PostgreSQL pool error", { error });
  });

  return pool;
}

async function closePostgresPool(pool, logger) {
  if (!pool) return;
  try {
    await pool.end();
  } catch (error) {
    logger?.warn("Error closing PostgreSQL pool", { error });
  }
}

module.exports = {
  createPostgresPool,
  closePostgresPool
};
