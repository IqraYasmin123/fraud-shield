const state = {
  filter: "all",
  userQuery: "",
  selectedId: null,
  currentRules: null,
};

function getApiKey() {
  return sessionStorage.getItem("fraudshield_api_key") || "";
}

function setApiKey(key) {
  if (key) sessionStorage.setItem("fraudshield_api_key", key);
}

function escapeHtml(value) {
  if (value === null || value === undefined) return "";
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function showToast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.style.display = "block";
  setTimeout(() => { el.style.display = "none"; }, 2800);
}

async function api(path, options = {}) {
  const headers = { "Content-Type": "application/json" };
  const key = getApiKey();
  if (key) headers["X-API-Key"] = key;

  const res = await fetch(path, { headers, ...options });
  if (res.status === 401) {
    document.getElementById("authModal").showModal();
    throw new Error("Analyst API key required");
  }
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(err.detail || "Request failed");
  }
  return res.json();
}

async function loadStats() {
  const s = await api("/stats");
  document.getElementById("kpiFlagged").textContent = s.flagged_count;
  document.getElementById("kpiHigh").textContent = s.high_risk_count;
  document.getElementById("kpiAml").textContent = s.aml_alerts_count;
  document.getElementById("kpiPending").textContent = s.pending_review_count;
  document.getElementById("kpiAvg").textContent = s.average_risk_score;

  const total = s.total_transactions || 0;
  document.getElementById("segLow").style.width = `${total ? (s.low_risk_count / total) * 100 : 0}%`;
  document.getElementById("segMed").style.width = `${total ? (s.medium_risk_count / total) * 100 : 0}%`;
  document.getElementById("segHigh").style.width = `${total ? (s.high_risk_count / total) * 100 : 0}%`;
  document.getElementById("distLegend").textContent =
    `LOW ${s.low_risk_count} · MEDIUM ${s.medium_risk_count} · HIGH ${s.high_risk_count}`;
}

async function loadAuditBadge() {
  const audit = await api("/audit/verify");
  const pill = document.getElementById("btnVerifyAudit");
  pill.classList.toggle("invalid", !audit.valid);
  pill.textContent = audit.valid
    ? `Audit Chain: Verified (${audit.checked_entries})`
    : `Audit Chain: Tamper Detected (#${audit.broken_at_id})`;
  return audit;
}

function wireTableInteractions(tbody) {
  tbody.querySelectorAll("tr[data-id]").forEach((row) => {
    row.addEventListener("click", (e) => {
      if (e.target.closest(".user-link")) return;
      selectTransaction(Number(row.dataset.id));
    });
  });
  tbody.querySelectorAll(".user-link").forEach((btn) => {
    btn.addEventListener("click", () => openUserHistory(btn.dataset.user));
  });
}

async function loadTransactions() {
  const params = new URLSearchParams({ limit: "100" });
  if (state.filter === "flagged") params.set("flagged", "true");
  else if (state.filter !== "all") params.set("review_status", state.filter);
  if (state.userQuery.trim()) params.set("user", state.userQuery.trim());

  const data = await api(`/transactions?${params.toString()}`);
  document.getElementById("txCountLabel").textContent = `${data.total} record(s)`;
  const tbody = document.getElementById("txTableBody");

  if (!data.items.length) {
    tbody.innerHTML = '<tr><td colspan="6" class="empty">No matching transactions.</td></tr>';
    return;
  }

  tbody.innerHTML = data.items.map((tx) => `
    <tr data-id="${tx.id}" class="${tx.id === state.selectedId ? "selected" : ""}">
      <td>#${tx.id}</td>
      <td><button type="button" class="user-link" data-user="${escapeHtml(tx.user)}">${escapeHtml(tx.user)}</button></td>
      <td>$${Number(tx.amount).toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })}</td>
      <td><span class="badge badge-${escapeHtml(tx.risk_level)}">${tx.risk_score}% ${escapeHtml(tx.risk_level)}</span></td>
      <td><span class="badge badge-status">${escapeHtml(tx.review_status)}</span></td>
      <td>${escapeHtml(tx.location || "—")} / ${escapeHtml(tx.channel || "—")}</td>
    </tr>
  `).join("");

  wireTableInteractions(tbody);
}

async function loadAmlAlerts() {
  const data = await api("/transactions?detection_category=AML&limit=100");
  document.getElementById("amlCountLabel").textContent = `${data.total} AML alert(s)`;
  const tbody = document.getElementById("amlTableBody");

  if (!data.items.length) {
    tbody.innerHTML = '<tr><td colspan="6" class="empty">No Money Laundering alerts detected yet.</td></tr>';
    return;
  }

  tbody.innerHTML = data.items.map((tx) => {
    const amlRules = tx.rule_contributions
      .filter((r) => r.triggered && r.category === "AML")
      .map((r) => r.rule_name)
      .join(", ");
    return `
      <tr data-id="${tx.id}" class="${tx.id === state.selectedId ? "selected" : ""}">
        <td>#${tx.id}</td>
        <td><button type="button" class="user-link" data-user="${escapeHtml(tx.user)}">${escapeHtml(tx.user)}</button></td>
        <td>$${Number(tx.amount).toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })}</td>
        <td><span class="badge badge-${escapeHtml(tx.risk_level)}">${tx.risk_score}% ${escapeHtml(tx.risk_level)}</span></td>
        <td><span class="badge badge-AML">${escapeHtml(amlRules || "AML")}</span></td>
        <td>${escapeHtml(tx.location || "—")} / ${escapeHtml(tx.channel || "—")}</td>
      </tr>
    `;
  }).join("");

  wireTableInteractions(tbody);
}

async function selectTransaction(txId) {
  state.selectedId = txId;
  document.querySelectorAll("tr[data-id]").forEach((r) => {
    r.classList.toggle("selected", Number(r.dataset.id) === txId);
  });

  const tx = await api(`/transactions/${txId}`);
  const rulesHtml = tx.rule_contributions.map((r) => `
    <div class="rule-card ${r.triggered ? "triggered" : ""}">
      <div class="rule-head">
        <span>${escapeHtml(r.rule_name)} <span class="badge badge-${escapeHtml(r.category)}">${escapeHtml(r.category)}</span></span>
        <span>${r.triggered ? `+${r.points} pts` : "0 pts"}</span>
      </div>
      <div class="rule-reason">${escapeHtml(r.reason)}</div>
    </div>
  `).join("");

  const auditHtml = (tx.review_history && tx.review_history.length)
    ? `<div class="audit-trail">${tx.review_history.map((a) => `
        <div class="audit-entry">
          <strong>${escapeHtml(a.reviewed_by)}</strong>: ${escapeHtml(a.previous_status)} → ${escapeHtml(a.new_status)}
          ${a.notes ? `(${escapeHtml(a.notes)})` : ""}
        </div>`).join("")}</div>`
    : "";

  const reviewHtml = tx.flagged ? `
    <div class="review-box">
      <div class="section-subtitle">Analyst Review Workflow</div>
      <textarea id="reviewNotes" placeholder="Optional investigation notes...">${escapeHtml(tx.review_notes || "")}</textarea>
      <div class="review-btns">
        <button data-review="REVIEWED">Mark Reviewed</button>
        <button class="btn-warn" data-review="CONFIRMED_SUSPICIOUS">Confirm Suspicious</button>
        <button class="btn-ok" data-review="CLEARED">Clear</button>
      </div>
      ${auditHtml}
    </div>
  ` : `<div class="review-box review-muted">Low-risk transaction — manual review not required.</div>`;

  document.getElementById("detailPanel").innerHTML = `
    <div class="score-box">
      <div class="score-row">
        <span class="score-num score-num-${escapeHtml(tx.risk_level)}">${tx.risk_score}%</span>
        <span class="badge badge-${escapeHtml(tx.risk_level)}">${escapeHtml(tx.risk_level)} RISK</span>
      </div>
      <div class="bar-track"><div class="bar-fill bar-${escapeHtml(tx.risk_level)}" id="detailBarFill"></div></div>
      <div class="summary-line">${escapeHtml(tx.summary)}</div>
    </div>
    <div class="meta-grid">
      <div class="meta-item"><span>User</span><strong>${escapeHtml(tx.user)}</strong></div>
      <div class="meta-item"><span>Amount</span><strong>$${Number(tx.amount).toFixed(2)}</strong></div>
      <div class="meta-item"><span>Category</span><strong>${escapeHtml(tx.detection_category)}</strong></div>
      <div class="meta-item"><span>Action</span><strong>${escapeHtml(tx.recommended_action)}</strong></div>
      <div class="meta-item"><span>Location / Channel</span><strong>${escapeHtml(tx.location || "—")} / ${escapeHtml(tx.channel || "—")}</strong></div>
      <div class="meta-item"><span>Review Status</span><strong>${escapeHtml(tx.review_status)}</strong></div>
    </div>
    <div class="section-subtitle">Rule Contributions (Fraud &amp; AML)</div>
    <div class="rules-list">${rulesHtml}</div>
    ${reviewHtml}
  `;
  document.getElementById("detailBarFill").style.width = `${tx.risk_score}%`;

  document.querySelectorAll("[data-review]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        const notes = document.getElementById("reviewNotes").value.trim() || null;
        await api(`/transactions/${tx.id}/review`, {
          method: "PATCH",
          body: JSON.stringify({ status: btn.dataset.review, notes }),
        });
        showToast(`Transaction #${tx.id} marked ${btn.dataset.review}`);
        await refreshAll();
        await selectTransaction(tx.id);
      } catch (err) {
        showToast(err.message);
      }
    });
  });
}

async function openUserHistory(username) {
  try {
    const h = await api(`/users/${encodeURIComponent(username)}/history`);
    const rw = h.rolling_window;
    document.getElementById("userHistoryBody").innerHTML = `
      <div class="meta-grid">
        <div class="meta-item"><span>User</span><strong>${escapeHtml(h.user)}</strong></div>
        <div class="meta-item"><span>Total Transactions</span><strong>${h.total_transactions}</strong></div>
        <div class="meta-item"><span>Lifetime Volume</span><strong>$${Number(h.lifetime_amount).toFixed(2)}</strong></div>
        <div class="meta-item"><span>Lifetime Average</span><strong>$${Number(h.average_amount).toFixed(2)}</strong></div>
        <div class="meta-item"><span>Rolling Window Count</span><strong>${rw.transaction_count}</strong></div>
        <div class="meta-item"><span>Rolling Window Total</span><strong>$${Number(rw.total_amount).toFixed(2)}</strong></div>
      </div>
      <div class="section-subtitle">Locations in Rolling Window</div>
      <div class="rule-card">${escapeHtml(rw.distinct_locations.join(", ") || "None")}</div>
    `;
    document.getElementById("userModal").showModal();
  } catch (err) {
    showToast(err.message);
  }
}

async function refreshAll() {
  await Promise.all([loadStats(), loadTransactions(), loadAmlAlerts(), loadAuditBadge()]);
}

document.querySelectorAll(".tab[data-filter]").forEach((tab) => {
  tab.addEventListener("click", () => {
    document.querySelectorAll(".tab[data-filter]").forEach((t) => t.classList.remove("active"));
    tab.classList.add("active");
    state.filter = tab.dataset.filter;
    loadTransactions();
  });
});

document.getElementById("searchUser").addEventListener("input", (e) => {
  state.userQuery = e.target.value;
  loadTransactions();
});

document.getElementById("btnLoadSample").addEventListener("click", async () => {
  try {
    const res = await api("/dataset/load", { method: "POST" });
    showToast(`Loaded ${res.loaded_count} transactions (${res.flagged_count} flagged)`);
    await refreshAll();
  } catch (err) {
    showToast(err.message);
  }
});

document.getElementById("btnVerifyAudit").addEventListener("click", async () => {
  const audit = await loadAuditBadge();
  showToast(
    audit.valid
      ? `SHA-256 chain valid (${audit.checked_entries} entries)`
      : `Chain broken at entry #${audit.broken_at_id}`
  );
});

const submitModal = document.getElementById("submitModal");
const submitForm = document.getElementById("submitForm");
const dryRunBox = document.getElementById("dryRunResult");

function readSubmitPayload() {
  const fd = new FormData(submitForm);
  return {
    user: fd.get("user"),
    amount: Number(fd.get("amount")),
    timestamp: fd.get("timestamp"),
    location: fd.get("location") || null,
    channel: fd.get("channel") || null,
  };
}

document.getElementById("btnOpenSubmit").addEventListener("click", () => {
  submitForm.timestamp.value = new Date().toISOString();
  dryRunBox.style.display = "none";
  submitModal.showModal();
});
document.getElementById("btnCancelSubmit").addEventListener("click", () => submitModal.close());

document.getElementById("btnDryRun").addEventListener("click", async () => {
  if (!submitForm.reportValidity()) return;
  try {
    const preview = await api("/transactions/score", {
      method: "POST",
      body: JSON.stringify(readSubmitPayload()),
    });
    dryRunBox.style.display = "block";
    dryRunBox.innerHTML = `<strong>Dry-Run Preview:</strong> ${escapeHtml(preview.summary)} · Category: <strong>${escapeHtml(preview.detection_category)}</strong>`;
  } catch (err) {
    showToast(err.message);
  }
});

submitForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const created = await api("/transactions", {
      method: "POST",
      body: JSON.stringify(readSubmitPayload()),
    });
    submitModal.close();
    submitForm.reset();
    showToast(`Scored #${created.id}: ${created.risk_level} (${created.risk_score}%)`);
    await refreshAll();
    await selectTransaction(created.id);
  } catch (err) {
    showToast(err.message);
  }
});

const rulesModal = document.getElementById("rulesModal");
const rulesForm = document.getElementById("rulesForm");
document.getElementById("btnOpenRules").addEventListener("click", async () => {
  state.currentRules = await api("/rules");
  for (const key of [
    "high_amount_threshold",
    "user_spike_multiplier",
    "rapid_tx_threshold",
    "location_change_window_seconds",
    "rolling_volume_threshold",
    "zscore_threshold",
    "channel_hop_threshold",
  ]) {
    rulesForm[key].value = state.currentRules[key];
  }
  rulesModal.showModal();
});
document.getElementById("btnCancelRules").addEventListener("click", () => rulesModal.close());
rulesForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const fd = new FormData(rulesForm);
    const payload = {
      ...state.currentRules,
      high_amount_threshold: Number(fd.get("high_amount_threshold")),
      user_spike_multiplier: Number(fd.get("user_spike_multiplier")),
      rapid_tx_threshold: Number(fd.get("rapid_tx_threshold")),
      location_change_window_seconds: Number(fd.get("location_change_window_seconds")),
      rolling_volume_threshold: Number(fd.get("rolling_volume_threshold")),
      zscore_threshold: Number(fd.get("zscore_threshold")),
      channel_hop_threshold: Number(fd.get("channel_hop_threshold")),
    };
    await api("/rules", { method: "PUT", body: JSON.stringify(payload) });
    rulesModal.close();
    showToast("Rule thresholds updated");
  } catch (err) {
    showToast(err.message);
  }
});

document.getElementById("btnCloseUserModal").addEventListener("click", () => {
  document.getElementById("userModal").close();
});

document.getElementById("btnOpenAuth").addEventListener("click", () => {
  document.getElementById("authModal").showModal();
});
document.getElementById("btnCancelAuth").addEventListener("click", () => {
  document.getElementById("authModal").close();
});
document.getElementById("authForm").addEventListener("submit", (e) => {
  e.preventDefault();
  const key = new FormData(e.target).get("api_key").trim();
  if (key) {
    setApiKey(key);
    document.getElementById("authModal").close();
    showToast("Analyst API key saved for this session");
  }
});

refreshAll();
