(() => {
  const SESSION_KEY = "rateguard_admin_key";
  let adminKey = sessionStorage.getItem(SESSION_KEY) || "";
  let currentTab = "overview";
  let policiesCache = [];
  let refreshTimer = null;
  let toastTimer = null;

  const TAB_META = {
    overview: ["Overview", "Real-time health, decisions, and live endpoint probe"],
    simulator: ["Live Simulator", "Run concurrent or sequential bursts directly against Redis Lua scripts"],
    policies: ["Policies", "Configure rate-limiting algorithms, quotas, windows, and failure modes"],
    keys: ["API Keys", "Issue and revoke SHA-256 / HMAC-hashed client API keys"],
    rules: ["Route Rules", "Map HTTP methods and path patterns to rate-limit policies"],
    audit: ["Audit Log", "Immutable history of administrative changes"]
  };

  function el(tag, attrs = {}, text = null) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (k === "className") node.className = v;
      else node.setAttribute(k, v);
    }
    if (text !== null && text !== undefined) node.textContent = String(text);
    return node;
  }

  function showToast(message, type = "success") {
    const toast = document.getElementById("toast");
    toast.textContent = message;
    toast.className = `toast ${type}`;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toast.classList.add("hidden"), 3500);
  }

  function formatTime(iso) {
    if (!iso) return "—";
    try {
      return new Date(iso).toLocaleTimeString();
    } catch {
      return String(iso);
    }
  }

  function formatUptime(sec) {
    const s = Number(sec) || 0;
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const r = s % 60;
    return h > 0 ? `${h}h ${m}m ${r}s` : m > 0 ? `${m}m ${r}s` : `${r}s`;
  }

  async function apiFetch(url, options = {}, useAdmin = true) {
    const headers = { ...(options.headers || {}) };
    if (options.body && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    if (useAdmin && adminKey) {
      headers.Authorization = `Bearer ${adminKey}`;
    }

    const res = await fetch(url, { ...options, headers });
    let data = null;
    try {
      data = await res.json();
    } catch {
      data = null;
    }

    if (!res.ok) {
      const msg = data?.message || `HTTP ${res.status}`;
      const err = new Error(msg);
      err.status = res.status;
      throw err;
    }
    return data;
  }

  function updateAuthButton() {
    const btn = document.getElementById("authActionBtn");
    btn.textContent = adminKey ? "Disconnect Admin Key" : "Connect Admin Key";
  }

  function openAuthModal() {
    document.getElementById("authModal").classList.remove("hidden");
    document.getElementById("adminKeyInput").focus();
  }

  function closeAuthModal() {
    document.getElementById("authModal").classList.add("hidden");
    document.getElementById("adminKeyInput").value = "";
  }

  async function checkPublicHealth() {
    const apiDot = document.getElementById("apiDot");
    const apiText = document.getElementById("apiStatusText");
    const redisDot = document.getElementById("redisDot");
    const redisText = document.getElementById("redisStatusText");

    try {
      const live = await apiFetch("/livez", {}, false);
      apiDot.className = "dot ok";
      apiText.textContent = `API v${live.version} online`;
      document.getElementById("appVersion").textContent = `v${live.version} Control Plane`;
      document.getElementById("uptimeBadge").textContent = `Uptime: ${formatUptime(live.uptimeSeconds)}`;
    } catch {
      apiDot.className = "dot bad";
      apiText.textContent = "API unreachable";
    }

    try {
      const ready = await apiFetch("/readyz", {}, false);
      redisDot.className = "dot ok";
      redisText.textContent = `Redis ready (${ready.checks.policyStore})`;
    } catch {
      redisDot.className = "dot bad";
      redisText.textContent = "Redis unavailable";
    }
  }

  function renderAlgorithmBars(byAlgorithm) {
    const container = document.getElementById("algoBreakdown");
    container.textContent = "";
    const entries = Object.entries(byAlgorithm || {});
    if (entries.length === 0) {
      container.appendChild(el("div", { className: "empty-state" }, "No rate-limit decisions recorded yet."));
      return;
    }

    for (const [algo, counts] of entries) {
      const total = (counts.allowed || 0) + (counts.blocked || 0) + (counts.errors || 0);
      const allowPct = total > 0 ? Math.round(((counts.allowed || 0) / total) * 100) : 0;
      const blockPct = total > 0 ? Math.round(((counts.blocked || 0) / total) * 100) : 0;

      const row = el("div", { className: "bar-row" });
      const label = el("div", { className: "bar-label" });
      label.appendChild(el("span", {}, algo));
      label.appendChild(el("span", {}, `${counts.allowed || 0} allowed / ${counts.blocked || 0} blocked`));

      const track = el("div", { className: "bar-track" });
      const fAllow = el("div", { className: "bar-fill-allow" });
      fAllow.style.width = `${allowPct}%`;
      const fBlock = el("div", { className: "bar-fill-block" });
      fBlock.style.width = `${blockPct}%`;
      track.append(fAllow, fBlock);

      row.append(label, track);
      container.appendChild(row);
    }
  }

  function renderRecentEvents(events) {
    const body = document.getElementById("recentEventsBody");
    body.textContent = "";
    if (!events || events.length === 0) {
      const tr = el("tr");
      tr.appendChild(el("td", { colspan: "6", className: "empty-cell" }, "No decisions recorded yet."));
      body.appendChild(tr);
      return;
    }

    for (const ev of events) {
      const tr = el("tr");
      const badgeClass = ev.outcome === "allowed" ? "allow" : ev.outcome === "blocked" ? "block" : "warn";
      tr.appendChild(el("td", {}, formatTime(ev.timestamp)));
      const outTd = el("td");
      outTd.appendChild(el("span", { className: `badge ${badgeClass}` }, ev.outcome));
      tr.appendChild(outTd);
      tr.appendChild(el("td", {}, ev.algorithm));
      tr.appendChild(el("td", {}, ev.policy));
      tr.appendChild(el("td", {}, ev.route || "—"));
      const reqTd = el("td");
      reqTd.appendChild(el("code", {}, ev.requestId ? ev.requestId.slice(0, 12) : "—"));
      tr.appendChild(reqTd);
      body.appendChild(tr);
    }
  }

  function populatePolicySelects(policies) {
    for (const id of ["keyPolicyId", "rulePolicyId"]) {
      const select = document.getElementById(id);
      const prev = select.value;
      select.textContent = "";
      for (const p of policies) {
        const opt = el("option", { value: p.id }, `${p.name} (${p.algorithm}: ${p.limit}/${p.windowSeconds}s)`);
        select.appendChild(opt);
      }
      if (prev && policies.some((p) => p.id === prev)) select.value = prev;
    }
  }

  async function loadOverview() {
    await checkPublicHealth();
    if (!adminKey) return;

    try {
      const { data } = await apiFetch("/api/v1/admin/overview");
      const d = data.metrics.decisions;
      document.getElementById("kpiTotal").textContent = d.total;
      document.getElementById("kpiHttpFoot").textContent = `HTTP total: ${data.metrics.http.total}`;
      document.getElementById("kpiAllowed").textContent = d.allowed;
      const rate = d.total > 0 ? Math.round((d.allowed / d.total) * 100) : 100;
      document.getElementById("kpiAllowRate").textContent = `Allow rate: ${rate}%`;
      document.getElementById("kpiBlocked").textContent = d.blocked;
      document.getElementById("kpiFailFoot").textContent = `Fail closed: ${d.failClosed} / open: ${d.failOpen}`;
      document.getElementById("kpiAssets").textContent = `${data.counts.activeKeys} / ${data.counts.policies}`;
      document.getElementById("kpiBackend").textContent = `Store: ${data.backend} | Rules: ${data.counts.routeRules}`;

      renderAlgorithmBars(d.byAlgorithm);
      renderRecentEvents(data.metrics.recentEvents);
    } catch (err) {
      if (err.status === 401 || err.status === 404) {
        showToast(`Admin API: ${err.message}`, "error");
      }
    }
  }

  async function loadPolicies() {
    if (!adminKey) return;
    const { data } = await apiFetch("/api/v1/admin/policies");
    policiesCache = data;
    populatePolicySelects(data);

    const body = document.getElementById("policiesBody");
    body.textContent = "";
    for (const p of data) {
      const tr = el("tr");
      tr.appendChild(el("td", {}, p.name));
      tr.appendChild(el("td", {}, p.algorithm));
      tr.appendChild(el("td", {}, p.limit));
      tr.appendChild(el("td", {}, `${p.windowSeconds}s`));
      tr.appendChild(el("td", {}, p.failMode || "default"));
      const act = el("td");
      if (p.id !== "default") {
        const delBtn = el("button", { className: "btn btn-danger btn-sm" }, "Delete");
        delBtn.addEventListener("click", async () => {
          try {
            await apiFetch(`/api/v1/admin/policies/${p.id}`, { method: "DELETE" });
            showToast(`Policy "${p.name}" deleted`);
            loadPolicies();
          } catch (err) {
            showToast(err.message, "error");
          }
        });
        act.appendChild(delBtn);
      } else {
        act.appendChild(el("span", { className: "muted small" }, "Built-in"));
      }
      tr.appendChild(act);
      body.appendChild(tr);
    }
  }

  async function loadKeys() {
    if (!adminKey) return;
    if (policiesCache.length === 0) await loadPolicies();
    const { data } = await apiFetch("/api/v1/admin/keys");
    const body = document.getElementById("keysBody");
    body.textContent = "";
    if (data.length === 0) {
      const tr = el("tr");
      tr.appendChild(el("td", { colspan: "6", className: "empty-cell" }, "No API keys issued yet."));
      body.appendChild(tr);
      return;
    }

    for (const k of data) {
      const tr = el("tr");
      const pTd = el("td");
      pTd.appendChild(el("code", {}, `${k.prefix}_...`));
      tr.appendChild(pTd);
      tr.appendChild(el("td", {}, k.name));
      tr.appendChild(el("td", {}, k.ownerEmail || "—"));
      tr.appendChild(el("td", {}, k.policyName || k.policyId));
      const sTd = el("td");
      sTd.appendChild(el("span", { className: `badge ${k.isActive ? "allow" : "block"}` }, k.isActive ? "active" : "revoked"));
      tr.appendChild(sTd);
      const act = el("td");
      if (k.isActive) {
        const revBtn = el("button", { className: "btn btn-danger btn-sm" }, "Revoke");
        revBtn.addEventListener("click", async () => {
          try {
            await apiFetch(`/api/v1/admin/keys/${k.id}`, { method: "DELETE" });
            showToast(`Revoked key ${k.prefix}`);
            loadKeys();
          } catch (err) {
            showToast(err.message, "error");
          }
        });
        act.appendChild(revBtn);
      } else {
        act.appendChild(el("span", { className: "muted small" }, formatTime(k.revokedAt)));
      }
      tr.appendChild(act);
      body.appendChild(tr);
    }
  }

  async function loadRules() {
    if (!adminKey) return;
    if (policiesCache.length === 0) await loadPolicies();
    const { data } = await apiFetch("/api/v1/admin/rules");
    const body = document.getElementById("rulesBody");
    body.textContent = "";
    if (data.length === 0) {
      const tr = el("tr");
      tr.appendChild(el("td", { colspan: "5", className: "empty-cell" }, "No route rules configured."));
      body.appendChild(tr);
      return;
    }

    for (const r of data) {
      const tr = el("tr");
      tr.appendChild(el("td", {}, r.priority));
      tr.appendChild(el("td", {}, r.method));
      const pathTd = el("td");
      pathTd.appendChild(el("code", {}, r.pathPattern));
      tr.appendChild(pathTd);
      tr.appendChild(el("td", {}, r.policyName || r.policyId));
      const act = el("td");
      const delBtn = el("button", { className: "btn btn-danger btn-sm" }, "Remove");
      delBtn.addEventListener("click", async () => {
        try {
          await apiFetch(`/api/v1/admin/rules/${r.id}`, { method: "DELETE" });
          showToast("Route rule removed");
          loadRules();
        } catch (err) {
          showToast(err.message, "error");
        }
      });
      act.appendChild(delBtn);
      tr.appendChild(act);
      body.appendChild(tr);
    }
  }

  async function loadAudit() {
    if (!adminKey) return;
    const { data } = await apiFetch("/api/v1/admin/audit?limit=50");
    const body = document.getElementById("auditBody");
    body.textContent = "";
    if (data.length === 0) {
      const tr = el("tr");
      tr.appendChild(el("td", { colspan: "6", className: "empty-cell" }, "No audit entries yet."));
      body.appendChild(tr);
      return;
    }

    for (const item of data) {
      const tr = el("tr");
      tr.appendChild(el("td", {}, formatTime(item.createdAt)));
      tr.appendChild(el("td", {}, item.actor));
      tr.appendChild(el("td", {}, item.action));
      tr.appendChild(el("td", {}, `${item.targetType}:${String(item.targetId || "").slice(0, 8)}`));
      const metaTd = el("td");
      metaTd.appendChild(el("code", {}, JSON.stringify(item.metadata || {})));
      tr.appendChild(metaTd);
      const reqTd = el("td");
      reqTd.appendChild(el("code", {}, item.requestId ? item.requestId.slice(0, 10) : "—"));
      tr.appendChild(reqTd);
      body.appendChild(tr);
    }
  }

  async function refreshCurrentTab() {
    try {
      if (currentTab === "overview") await loadOverview();
      else if (currentTab === "policies") await loadPolicies();
      else if (currentTab === "keys") await loadKeys();
      else if (currentTab === "rules") await loadRules();
      else if (currentTab === "audit") await loadAudit();
      else await checkPublicHealth();
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  function switchTab(tab) {
    currentTab = tab;
    document.querySelectorAll(".nav-item").forEach((b) => {
      b.classList.toggle("active", b.dataset.tab === tab);
    });
    document.querySelectorAll(".tab-panel").forEach((p) => {
      p.classList.toggle("active", p.id === `tab-${tab}`);
    });
    const [title, subtitle] = TAB_META[tab] || ["RateGuard", ""];
    document.getElementById("pageTitle").textContent = title;
    document.getElementById("pageSubtitle").textContent = subtitle;
    refreshCurrentTab();
  }

  async function runProbe(count) {
    const list = document.getElementById("probeResults");
    for (let i = 0; i < count; i++) {
      const start = performance.now();
      const res = await fetch("/api/limited");
      const ms = (performance.now() - start).toFixed(1);
      const remaining = res.headers.get("ratelimit-remaining") ?? "?";
      const limit = res.headers.get("ratelimit-limit") ?? "?";
      const retry = res.headers.get("retry-after");

      const item = el("div", { className: "probe-item" });
      const left = el("span", { className: `badge ${res.ok ? "allow" : "block"}` }, `${res.status}`);
      const mid = el("span", {}, `rem ${remaining}/${limit}${retry ? ` · retry ${retry}s` : ""}`);
      const right = el("span", { className: "muted" }, `${ms}ms`);
      item.append(left, mid, right);
      list.prepend(item);
    }
    if (adminKey) loadOverview();
  }

  function scheduleAutoRefresh() {
    clearInterval(refreshTimer);
    if (document.getElementById("autoRefreshToggle").checked) {
      refreshTimer = setInterval(() => {
        if (currentTab === "overview") loadOverview();
      }, 3000);
    }
  }

  // Event wiring
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  document.getElementById("refreshBtn").addEventListener("click", refreshCurrentTab);
  document.getElementById("autoRefreshToggle").addEventListener("change", scheduleAutoRefresh);

  document.getElementById("authActionBtn").addEventListener("click", () => {
    if (adminKey) {
      adminKey = "";
      sessionStorage.removeItem(SESSION_KEY);
      updateAuthButton();
      showToast("Admin key disconnected");
      refreshCurrentTab();
    } else {
      openAuthModal();
    }
  });
  document.getElementById("authCancelBtn").addEventListener("click", closeAuthModal);

  document.getElementById("authForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const candidate = document.getElementById("adminKeyInput").value.trim();
    if (!candidate) return;
    adminKey = candidate;
    try {
      await apiFetch("/api/v1/admin/overview");
      sessionStorage.setItem(SESSION_KEY, adminKey);
      updateAuthButton();
      closeAuthModal();
      showToast("Connected to RateGuard Admin API");
      await loadPolicies();
      await refreshCurrentTab();
    } catch (err) {
      adminKey = "";
      showToast(`Connection failed: ${err.message}`, "error");
    }
  });

  document.getElementById("probeOneBtn").addEventListener("click", () => runProbe(1));
  document.getElementById("probeBurstBtn").addEventListener("click", () => runProbe(6));
  document.getElementById("clearProbeBtn").addEventListener("click", () => {
    document.getElementById("probeResults").textContent = "";
  });

  document.getElementById("copyKeyBtn").addEventListener("click", async () => {
    const raw = document.getElementById("revealedRawKey").textContent;
    await navigator.clipboard.writeText(raw);
    showToast("API key copied to clipboard");
  });
  document.getElementById("closeRevealBtn").addEventListener("click", () => {
    document.getElementById("revealedRawKey").textContent = "";
    document.getElementById("keyRevealModal").classList.add("hidden");
  });

  document.getElementById("simForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!adminKey) {
      openAuthModal();
      return;
    }
    try {
      const payload = {
        algorithm: document.getElementById("simAlgo").value,
        limit: Number(document.getElementById("simLimit").value),
        windowSeconds: Number(document.getElementById("simWindow").value),
        requests: Number(document.getElementById("simRequests").value),
        mode: document.getElementById("simMode").value,
        identifier: document.getElementById("simIdentifier").value.trim() || `sim-${Date.now()}`
      };
      const { data } = await apiFetch("/api/v1/admin/simulate", {
        method: "POST",
        body: JSON.stringify(payload)
      });
      document.getElementById("simSummary").textContent =
        `${data.algorithm} (${data.mode}) · Allowed: ${data.summary.allowed} · Blocked: ${data.summary.blocked} · Avg latency: ${data.summary.avgLatencyMs}ms`;
      const grid = document.getElementById("simResults");
      grid.textContent = "";
      for (const r of data.results) {
        const card = el("div", { className: `sim-card ${r.allowed ? "allow" : "block"}` });
        const top = el("div", { className: "sim-card-top" });
        top.append(el("span", {}, `#${r.index}`), el("span", { className: r.allowed ? "text-green" : "text-red" }, `${r.status}`));
        const detail = el("div", { className: "muted" }, `rem=${r.remaining} · reset=${r.resetIn}s · ${r.latencyMs}ms`);
        card.append(top, detail);
        grid.appendChild(card);
      }
      showToast(`Simulation complete: ${data.summary.allowed} allowed, ${data.summary.blocked} blocked`);
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  document.getElementById("policyForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!adminKey) { openAuthModal(); return; }
    try {
      const failModeVal = document.getElementById("policyFailMode").value;
      await apiFetch("/api/v1/admin/policies", {
        method: "POST",
        body: JSON.stringify({
          name: document.getElementById("policyName").value.trim(),
          algorithm: document.getElementById("policyAlgo").value,
          limit: Number(document.getElementById("policyLimit").value),
          windowSeconds: Number(document.getElementById("policyWindow").value),
          failMode: failModeVal || null
        })
      });
      e.target.reset();
      showToast("Policy created");
      loadPolicies();
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  document.getElementById("keyForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!adminKey) { openAuthModal(); return; }
    try {
      const created = await apiFetch("/api/v1/admin/keys", {
        method: "POST",
        body: JSON.stringify({
          name: document.getElementById("keyName").value.trim(),
          ownerEmail: document.getElementById("keyEmail").value.trim() || null,
          policyId: document.getElementById("keyPolicyId").value
        })
      });
      e.target.reset();
      document.getElementById("revealedRawKey").textContent = created.apiKey;
      document.getElementById("keyRevealModal").classList.remove("hidden");
      loadKeys();
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  document.getElementById("ruleForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!adminKey) { openAuthModal(); return; }
    try {
      await apiFetch("/api/v1/admin/rules", {
        method: "POST",
        body: JSON.stringify({
          method: document.getElementById("ruleMethod").value,
          pathPattern: document.getElementById("rulePath").value.trim(),
          policyId: document.getElementById("rulePolicyId").value,
          priority: Number(document.getElementById("rulePriority").value)
        })
      });
      e.target.reset();
      showToast("Route rule added");
      loadRules();
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  // Boot
  updateAuthButton();
  refreshCurrentTab();
  scheduleAutoRefresh();
})();
