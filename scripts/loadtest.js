// Lightweight dependency-free HTTP load tester for RateGuard.
// Usage: node scripts/loadtest.js --url http://localhost:3000/api/limited --requests 50 --concurrency 10

function parseArgs(argv) {
  const opts = {
    url: "http://127.0.0.1:3000/api/limited",
    requests: 50,
    concurrency: 10,
    apiKey: process.env.API_KEY || ""
  };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--url" && argv[i + 1]) opts.url = argv[++i];
    else if (argv[i] === "--requests" && argv[i + 1]) opts.requests = Number(argv[++i]);
    else if (argv[i] === "--concurrency" && argv[i + 1]) opts.concurrency = Number(argv[++i]);
    else if (argv[i] === "--api-key" && argv[i + 1]) opts.apiKey = argv[++i];
  }
  return opts;
}

function percentile(sorted, p) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1);
  return sorted[idx];
}

async function run() {
  const opts = parseArgs(process.argv.slice(2));
  const headers = opts.apiKey ? { "X-API-Key": opts.apiKey } : {};
  const latencies = [];
  const statuses = {};
  let completed = 0;
  let errors = 0;

  const startAll = performance.now();

  async function worker() {
    while (completed < opts.requests) {
      completed += 1;
      const start = performance.now();
      try {
        const res = await fetch(opts.url, { headers });
        await res.arrayBuffer();
        const ms = performance.now() - start;
        latencies.push(ms);
        statuses[res.status] = (statuses[res.status] || 0) + 1;
      } catch {
        errors += 1;
      }
    }
  }

  await Promise.all(
    Array.from({ length: Math.min(opts.concurrency, opts.requests) }, () => worker())
  );

  const totalMs = performance.now() - startAll;
  latencies.sort((a, b) => a - b);

  const report = {
    url: opts.url,
    totalRequests: opts.requests,
    concurrency: opts.concurrency,
    durationMs: Number(totalMs.toFixed(1)),
    rps: Number(((opts.requests / totalMs) * 1000).toFixed(1)),
    statuses,
    networkErrors: errors,
    latencyMs: {
      min: Number((latencies[0] || 0).toFixed(2)),
      p50: Number(percentile(latencies, 50).toFixed(2)),
      p95: Number(percentile(latencies, 95).toFixed(2)),
      p99: Number(percentile(latencies, 99).toFixed(2)),
      max: Number((latencies[latencies.length - 1] || 0).toFixed(2))
    }
  };

  console.log(JSON.stringify(report, null, 2));
}

run().catch((err) => {
  console.error("Load test failed:", err);
  process.exit(1);
});
