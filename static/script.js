const state = { csrf: "", refreshTimer: null, pendingPolls: new Map() };

const byId = (id) => document.getElementById(id);
const money = (amount) => new Intl.NumberFormat("en-KE", {
  style: "currency", currency: "KES", maximumFractionDigits: 0,
}).format(amount);

async function api(path, options = {}) {
  const headers = new Headers(options.headers || {});
  if (options.body) headers.set("Content-Type", "application/json");
  if (state.csrf && options.method && options.method !== "GET") {
    headers.set("X-CSRF-Token", state.csrf);
  }
  const response = await fetch(path, { ...options, headers, credentials: "same-origin" });
  let data = {};
  try { data = await response.json(); } catch { /* An empty response is reported below. */ }
  if (!response.ok) {
    if (response.status === 401 && !path.includes("/auth/login")) showLogin();
    throw new Error(data.detail || "Something went wrong. Please try again.");
  }
  return data;
}

async function refreshCsrf() {
  const data = await api("/api/auth/csrf");
  state.csrf = data.csrf_token;
}

function showLogin() {
  byId("dashboard-view").hidden = true;
  byId("login-view").hidden = false;
  byId("logout-button").hidden = true;
  if (state.refreshTimer) window.clearInterval(state.refreshTimer);
  state.refreshTimer = null;
}

function showDashboard(username) {
  byId("login-view").hidden = true;
  byId("dashboard-view").hidden = false;
  byId("logout-button").hidden = false;
  byId("admin-name").textContent = username || "Administrator";
  byId("today-label").textContent = new Intl.DateTimeFormat("en-KE", {
    day: "numeric", month: "short", year: "numeric",
  }).format(new Date());
  if (!state.refreshTimer) state.refreshTimer = window.setInterval(loadDashboard, 20000);
  loadDashboard();
}

async function loadEnvironment() {
  try {
    const health = await api("/api/health");
    const mode = health.environment;
    byId("environment-label").textContent = mode === "sandbox"
      ? "Sandbox · test only"
      : mode === "live"
        ? "Live mode · Go Live approval required"
        : "Daraja not configured";
    byId("environment-dot").classList.toggle("sandbox", mode === "sandbox");
  } catch {
    byId("environment-label").textContent = "Payment mode unavailable";
  }
}

function feedback(id, message, tone = "") {
  const element = byId(id);
  element.textContent = message;
  element.className = `form-feedback${tone ? ` ${tone}` : ""}`;
}

function formatDate(value) {
  if (!value) return "Just now";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : new Intl.DateTimeFormat("en-KE", {
    dateStyle: "medium", timeStyle: "short",
  }).format(date);
}

function renderTransactions(transactions) {
  const list = byId("transaction-list");
  list.replaceChildren();
  byId("empty-state").hidden = transactions.length > 0;
  byId("transaction-count").textContent = transactions.length
    ? `Showing ${transactions.length} recent transaction${transactions.length === 1 ? "" : "s"}`
    : "No transactions to show";
  for (const transaction of transactions) {
    const row = document.createElement("tr");
    const details = document.createElement("td");
    const name = document.createElement("span");
    name.className = "transaction-main";
    name.textContent = transaction.phone;
    const sub = document.createElement("span");
    sub.className = "transaction-sub";
    sub.textContent = `${transaction.description || transaction.reference} · ${formatDate(transaction.created_at)}`;
    details.append(name, sub);
    const amount = document.createElement("td");
    amount.className = "amount-cell";
    amount.textContent = money(transaction.amount);
    const statusCell = document.createElement("td");
    const badge = document.createElement("span");
    badge.className = `status-pill status-${transaction.status}`;
    badge.textContent = transaction.status === "successful"
      ? "Successful" : transaction.status === "pending" ? "Pending" : "Failed";
    statusCell.append(badge);
    row.append(details, amount, statusCell);
    list.append(row);
  }
}

async function loadDashboard() {
  try {
    const [stats, history] = await Promise.all([
      api("/api/dashboard"),
      api("/api/transactions?limit=8"),
    ]);
    byId("stat-collections").textContent = money(stats.total_collections);
    byId("stat-success").textContent = stats.successful_count;
    byId("stat-pending").textContent = stats.pending_count;
    byId("stat-failed").textContent = stats.failed_count;
    renderTransactions(history.transactions);
  } catch (error) {
    if (!byId("dashboard-view").hidden) feedback("payment-feedback", error.message);
  }
}

async function pollTransaction(transactionId, attempts = 0) {
  if (attempts >= 15) {
    state.pendingPolls.delete(transactionId);
    return;
  }
  try {
    const transaction = await api(`/api/transactions/${encodeURIComponent(transactionId)}/status`);
    if (transaction.status !== "pending") {
      state.pendingPolls.delete(transactionId);
      await loadDashboard();
      feedback(
        "payment-feedback",
        transaction.status === "successful"
          ? `Payment confirmed${transaction.receipt ? ` · M-PESA receipt ${transaction.receipt}` : ""}.`
          : "Payment was not completed. Check the transaction history for details.",
        transaction.status === "successful" ? "success" : "",
      );
      return;
    }
  } catch {
    state.pendingPolls.delete(transactionId);
    return;
  }
  window.setTimeout(() => pollTransaction(transactionId, attempts + 1), 4000);
}

byId("login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = byId("login-submit");
  button.disabled = true;
  feedback("login-feedback", "");
  try {
    await api("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({
        username: byId("username").value,
        password: byId("password").value,
      }),
    });
    await refreshCsrf();
    byId("password").value = "";
    showDashboard(byId("username").value.trim());
  } catch (error) {
    feedback("login-feedback", error.message);
  } finally {
    button.disabled = false;
  }
});

byId("logout-button").addEventListener("click", async () => {
  try {
    await api("/api/auth/logout", { method: "POST" });
    showLogin();
    await refreshCsrf();
  } catch (error) {
    feedback("payment-feedback", error.message);
  }
});

byId("payment-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = byId("send-button");
  const amount = Number(byId("amount").value);
  if (!Number.isInteger(amount) || amount < 1 || amount > 150000) {
    feedback("payment-feedback", "Enter a whole amount between KSh 1 and KSh 150,000.");
    return;
  }
  button.disabled = true;
  button.classList.add("is-loading");
  feedback("payment-feedback", "");
  try {
    const result = await api("/api/stk-push", {
      method: "POST",
      body: JSON.stringify({
        phone: byId("phone").value,
        amount,
        description: byId("description").value,
      }),
    });
    feedback("payment-feedback", result.message, "pending");
    byId("payment-form").reset();
    await loadDashboard();
    if (result.transaction_id && !state.pendingPolls.has(result.transaction_id)) {
      state.pendingPolls.set(result.transaction_id, true);
      window.setTimeout(() => pollTransaction(result.transaction_id), 4000);
    }
  } catch (error) {
    feedback("payment-feedback", error.message);
  } finally {
    button.disabled = false;
    button.classList.remove("is-loading");
  }
});

byId("refresh-button").addEventListener("click", loadDashboard);
byId("year").textContent = new Date().getFullYear();

async function boot() {
  try {
    await loadEnvironment();
    await refreshCsrf();
    const admin = await api("/api/auth/me");
    showDashboard(admin.username);
  } catch {
    showLogin();
  }
}

boot();
