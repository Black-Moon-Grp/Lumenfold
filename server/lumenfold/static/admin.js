const state = { csrf: "", exits: [], users: [], tab: "overview" };

function readCookie(name) {
  const parts = document.cookie.split(";").map((item) => item.trim());
  for (const part of parts) {
    if (part.startsWith(name + "=")) return decodeURIComponent(part.slice(name.length + 1));
  }
  return "";
}

function banner(message) {
  const node = document.getElementById("banner");
  if (!message) {
    node.hidden = true;
    node.textContent = "";
    return;
  }
  node.hidden = false;
  node.textContent = message;
}

async function api(path, options = {}) {
  const method = options.method || "GET";
  const headers = new Headers(options.headers || {});
  const isForm = options.body instanceof FormData;
  if (options.body && !isForm) headers.set("Content-Type", "application/json");
  if (method !== "GET" && state.csrf) headers.set("X-CSRF-Token", state.csrf);
  const response = await fetch(path, {
    method,
    headers,
    body: options.body ? (isForm ? options.body : JSON.stringify(options.body)) : undefined,
    credentials: "same-origin",
  });
  const text = await response.text();
  let data = null;
  if (text) {
    try { data = JSON.parse(text); } catch (_err) { data = { detail: "Unexpected response" }; }
  }
  if (response.status === 401) {
    showLogin();
    throw new Error("Sign in again");
  }
  if (!response.ok) {
    const detail = data && data.detail;
    throw new Error(typeof detail === "string" ? detail : "Request failed");
  }
  return data;
}

function showLogin() {
  document.getElementById("login-view").hidden = false;
  document.getElementById("app-view").hidden = true;
  document.getElementById("nav").hidden = true;
  document.getElementById("logout").hidden = true;
}

function showApp() {
  document.getElementById("login-view").hidden = true;
  document.getElementById("app-view").hidden = false;
  document.getElementById("nav").hidden = false;
  document.getElementById("logout").hidden = false;
}

function selectTab(name) {
  state.tab = name;
  document.querySelectorAll("#nav button").forEach((button) => {
    button.classList.toggle("active", button.dataset.tab === name);
  });
  document.querySelectorAll(".panel").forEach((panel) => {
    panel.hidden = panel.dataset.panel !== name;
  });
}

function bytes(value) {
  const size = Number(value || 0);
  if (size <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let index = 0;
  let current = size;
  while (current >= 1024 && index < units.length - 1) {
    current /= 1024;
    index += 1;
  }
  return `${current.toFixed(current >= 10 || index === 0 ? 0 : 1)} ${units[index]}`;
}

function when(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  return date.toLocaleString();
}

function renderOverview(data) {
  const cards = [
    ["Live exits", data.exits_active],
    ["Quarantine", data.exits_quarantine],
    ["Clients", data.users_enabled],
    ["Sessions", data.active_sessions],
    ["Traffic", bytes(data.used_bytes)],
    ["Xray", data.relay && data.relay.running ? "Up" : "Idle"],
  ];
  document.getElementById("stats").innerHTML = cards
    .map(([label, value]) => `<div class="stat"><b>${value}</b><span>${label}</span></div>`)
    .join("");
}

function actionButton(label, attrs) {
  return `<button type="button" class="ghost" ${attrs}>${label}</button>`;
}

function renderExits() {
  const live = state.exits.filter((item) => item.status !== "quarantine");
  const body = document.querySelector("#exit-table tbody");
  if (!live.length) {
    body.innerHTML = "";
    return;
  }
  body.innerHTML = live.map((item) => `<tr>
    <td><input type="checkbox" data-pick="${item.id}" /></td>
    <td>${escapeHtml(item.alias)}</td>
    <td>${escapeHtml(item.location)}</td>
    <td>${escapeHtml(item.host_masked)}</td>
    <td>${escapeHtml(item.protocol)}</td>
    <td>${escapeHtml(item.transport)}</td>
    <td>${escapeHtml(item.security)}</td>
    <td>${item.port}</td>
    <td class="status ${escapeHtml(item.status)}">${escapeHtml(item.status)}</td>
    <td>${item.latency_ms == null ? "—" : Math.round(item.latency_ms) + " ms"}</td>
    <td>
      ${actionButton("Test", `data-test="${item.id}"`)}
      ${actionButton("Speed", `data-speed="${item.id}"`)}
      ${actionButton(item.status === "disabled" ? "Enable" : "Disable", `data-disable="${item.id}" data-off="${item.status === "disabled" ? "0" : "1"}"`)}
      ${actionButton("Label", `data-label="${item.id}"`)}
    </td>
  </tr>`).join("");
}

function renderQuarantine() {
  const rows = state.exits.filter((item) => item.status === "quarantine");
  const body = document.querySelector("#quarantine-table tbody");
  if (!rows.length) {
    body.innerHTML = "";
    return;
  }
  body.innerHTML = rows.map((item) => `<tr>
    <td>${escapeHtml(item.alias)}</td>
    <td>${escapeHtml(item.host_masked)}</td>
    <td>${escapeHtml(item.protocol)}</td>
    <td>${escapeHtml(item.last_error || "—")}</td>
    <td>${when(item.last_check_at)}</td>
    <td>${actionButton("Retest", `data-retest="${item.id}"`)} ${actionButton("Delete", `data-drop="${item.id}"`)}</td>
  </tr>`).join("");
}

function renderUsers() {
  const body = document.querySelector("#user-table tbody");
  if (!state.users.length) {
    body.innerHTML = "";
    return;
  }
  body.innerHTML = state.users.map((user) => `<tr>
    <td>${escapeHtml(user.username)}</td>
    <td>${bytes(user.used_bytes)}</td>
    <td>${user.quota_bytes ? bytes(user.quota_bytes) : "Unlimited"}</td>
    <td>${user.expires_at ? when(user.expires_at) : "None"}</td>
    <td>${user.active_sessions}/${user.max_concurrent_sessions}</td>
    <td>${user.enabled ? "Enabled" : "Disabled"}</td>
    <td>
      ${actionButton("Limits", `data-limits="${user.id}"`)}
      ${actionButton("Revoke", `data-revoke="${user.id}"`)}
      ${actionButton("Delete", `data-user-delete="${user.id}"`)}
    </td>
  </tr>`).join("");
}

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

async function refresh() {
  banner("");
  const [overview, exits, users, relay] = await Promise.all([
    api("/api/admin/overview"),
    api("/api/admin/exits"),
    api("/api/admin/users"),
    api("/api/admin/relay"),
  ]);
  state.exits = exits.exits || [];
  state.users = users.users || [];
  renderOverview(overview);
  renderExits();
  renderQuarantine();
  renderUsers();
  const liveCount = state.exits.some((item) => item.status !== "quarantine");
  const quarantineCount = state.exits.some((item) => item.status === "quarantine");
  document.getElementById("exit-empty").hidden = liveCount;
  document.getElementById("quarantine-empty").hidden = quarantineCount;
  document.getElementById("user-empty").hidden = state.users.length > 0;
  document.querySelector("#exit-table").closest(".table-wrap").hidden = !liveCount;
  document.querySelector("#quarantine-table").closest(".table-wrap").hidden = !quarantineCount;
  document.querySelector("#user-table").closest(".table-wrap").hidden = state.users.length === 0;
  const relayCard = document.getElementById("relay-card");
  relayCard.innerHTML = `<p>State <strong>${escapeHtml(relay.state)}</strong></p>
    <p>Data port ${relay.relay_port} · TLS ${relay.tls ? "on" : "off"} · restarts ${relay.restarts}</p>
    <p>Active exits ${relay.active_exits} · leases ${relay.active_sessions}</p>
    <p class="muted">${relay.last_error_code ? "Last error code: " + escapeHtml(relay.last_error_code) : "No relay error."}</p>`;
}

function showToken(token) {
  document.getElementById("token-value").textContent = token;
  document.getElementById("token-dialog").showModal();
}

document.getElementById("login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  banner("");
  const form = new FormData(event.target);
  try {
    const data = await api("/api/admin/login", {
      method: "POST",
      body: { username: form.get("username"), password: form.get("password") },
    });
    state.csrf = data.csrf_token || readCookie("lf_csrf");
    showApp();
    await refresh();
  } catch (error) {
    banner(error.message);
  }
});

document.getElementById("logout").addEventListener("click", async () => {
  try { await api("/api/admin/logout", { method: "POST", body: {} }); } catch (_err) { /* signed out */ }
  showLogin();
});

document.querySelectorAll("#nav button").forEach((button) => {
  button.addEventListener("click", () => selectTab(button.dataset.tab));
});

document.getElementById("import-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = new FormData(event.target);
  const file = form.get("file");
  try {
    let report;
    if (file && file.size) {
      const body = new FormData();
      body.append("file", file);
      if (form.get("text")) body.append("text", form.get("text"));
      report = await api("/api/admin/exits/import", { method: "POST", body });
    } else {
      report = await api("/api/admin/exits/import", { method: "POST", body: { text: form.get("text") || "" } });
    }
    const rejected = (report.rejected || []).map((item) => `Line ${item.line}: ${item.reason}`).join(" · ");
    document.getElementById("import-result").textContent =
      `Imported ${report.imported}, published ${report.published}, quarantined ${report.quarantined}, duplicates ${report.skipped_duplicates}. ${rejected}`;
    event.target.reset();
    await refresh();
    if (report.quarantined) selectTab("quarantine");
  } catch (error) {
    banner(error.message);
  }
});

document.getElementById("recheck").addEventListener("click", async () => {
  try { await api("/api/admin/exits/recheck", { method: "POST", body: {} }); await refresh(); }
  catch (error) { banner(error.message); }
});

document.getElementById("delete-selected").addEventListener("click", async () => {
  const ids = [...document.querySelectorAll("[data-pick]:checked")].map((node) => Number(node.dataset.pick));
  if (!ids.length) return;
  try { await api("/api/admin/exits/bulk-delete", { method: "POST", body: { ids } }); await refresh(); }
  catch (error) { banner(error.message); }
});

document.getElementById("delete-quarantine").addEventListener("click", async () => {
  try { await api("/api/admin/exits/bulk-delete", { method: "POST", body: { status: "quarantine" } }); await refresh(); }
  catch (error) { banner(error.message); }
});

document.getElementById("user-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = new FormData(event.target);
  const amount = Number(form.get("quota") || 0);
  const body = {
    username: form.get("username"),
    max_concurrent_sessions: Number(form.get("sessions") || 1),
    quota_mb: form.get("unit") === "gb" ? 0 : amount,
    quota_gb: form.get("unit") === "gb" ? amount : null,
  };
  if (form.get("days")) body.expires_in_days = Number(form.get("days"));
  try {
    const created = await api("/api/admin/users", { method: "POST", body });
    event.target.reset();
    if (created.token) showToken(created.token);
    await refresh();
  } catch (error) {
    banner(error.message);
  }
});

document.body.addEventListener("click", async (event) => {
  const target = event.target.closest("button");
  if (!target) return;
  try {
    if (target.dataset.test) {
      const result = await api(`/api/admin/exits/${target.dataset.test}/test`, { method: "POST", body: {} });
      banner(`Probe ${result.ok ? "ok" : result.error_code || "failed"} · HTTP ${result.http_code}`);
      await refresh();
    } else if (target.dataset.speed) {
      const result = await api(`/api/admin/exits/${target.dataset.speed}/speed`, { method: "POST", body: {} });
      banner(result.ok ? `Down ${bytes(result.download_bps)}/s · up ${bytes(result.upload_bps)}/s` : `Speed test: ${result.error_code}`);
    } else if (target.dataset.disable) {
      await api(`/api/admin/exits/${target.dataset.disable}`, { method: "PATCH", body: { disabled: target.dataset.off === "1" } });
      await refresh();
    } else if (target.dataset.label) {
      const alias = window.prompt("Alias");
      const location = window.prompt("Location");
      if (!alias && !location) return;
      const body = {};
      if (alias) body.alias = alias;
      if (location) body.location = location;
      await api(`/api/admin/exits/${target.dataset.label}`, { method: "PATCH", body });
      await refresh();
    } else if (target.dataset.retest) {
      await api(`/api/admin/exits/${target.dataset.retest}`, { method: "PATCH", body: { disabled: false } });
      await refresh();
    } else if (target.dataset.drop) {
      await api(`/api/admin/exits/${target.dataset.drop}`, { method: "DELETE" });
      await refresh();
    } else if (target.dataset.limits) {
      const sessions = window.prompt("Max concurrent sessions", "1");
      const quota = window.prompt("Quota in MB (0 = unlimited)", "0");
      if (sessions == null) return;
      await api(`/api/admin/users/${target.dataset.limits}`, {
        method: "PATCH",
        body: { max_concurrent_sessions: Number(sessions), quota_mb: Number(quota || 0) },
      });
      await refresh();
    } else if (target.dataset.revoke) {
      const updated = await api(`/api/admin/users/${target.dataset.revoke}/revoke`, { method: "POST", body: {} });
      if (updated.token) showToken(updated.token);
      await refresh();
    } else if (target.dataset.userDelete) {
      await api(`/api/admin/users/${target.dataset.userDelete}`, { method: "DELETE" });
      await refresh();
    }
  } catch (error) {
    banner(error.message);
  }
});

document.getElementById("restart").addEventListener("click", async () => {
  try { await api("/api/admin/relay/restart", { method: "POST", body: {} }); await refresh(); }
  catch (error) { banner(error.message); }
});

document.getElementById("sweep").addEventListener("click", async () => {
  try {
    const result = await api("/api/admin/maintenance/sweep", { method: "POST", body: {} });
    banner(`Removed ${result.removed} stale session${result.removed === 1 ? "" : "s"}.`);
    await refresh();
  } catch (error) { banner(error.message); }
});

selectTab("overview");
if (!readCookie("lf_csrf")) {
  showLogin();
} else {
  state.csrf = readCookie("lf_csrf");
  api("/api/admin/session")
    .then(() => {
      showApp();
      return refresh();
    })
    .catch(() => showLogin());
}
