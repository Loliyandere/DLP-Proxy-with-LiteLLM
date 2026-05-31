"use strict";

// ── Helpers ────────────────────────────────────────────────────────────────
async function api(path, opts) {
  const res = await fetch(path, opts);
  if (!res.ok) {
    let msg = res.statusText;
    try { msg = (await res.json()).detail || msg; } catch (e) {}
    throw new Error(msg);
  }
  return res.json();
}
function el(id) { return document.getElementById(id); }
function esc(s) {
  return String(s == null ? "" : s)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}
function fmtBytes(n) {
  if (n < 1024) return n + " B";
  if (n < 1048576) return (n / 1024).toFixed(1) + " KB";
  return (n / 1048576).toFixed(2) + " MB";
}
function piiStr(pii) {
  const keys = Object.keys(pii || {});
  if (!keys.length) return "—";
  return keys.map(k => esc(k) + "×" + pii[k]).join(", ");
}

// ── Tab navigation ───────────────────────────────────────────────────────────
let logTimer = null;
document.querySelectorAll(".tab").forEach(btn => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach(b => b.classList.remove("active"));
    document.querySelectorAll(".page").forEach(p => p.classList.remove("active"));
    btn.classList.add("active");
    const tab = btn.dataset.tab;
    el(tab).classList.add("active");
    if (tab === "overview") loadStats();
    if (tab === "manage") { loadHashes(); loadFingerprints(); }
    // Logs polling only while the logs tab is visible.
    if (logTimer) { clearInterval(logTimer); logTimer = null; }
    if (tab === "logs") { loadLogs(); logTimer = setInterval(loadLogs, 2000); }
  });
});

// ── Overview ──────────────────────────────────────────────────────────────────
async function loadStats() {
  try {
    const s = await api("/api/stats");
    const cards = [
      ["Tổng sự kiện", s.total_events, ""],
      ["Đã chặn", s.blocked, "alert"],
      ["Đã redact", s.redacted, ""],
      ["File đã quét", s.file_uploads_scanned, ""],
      ["Khớp hash mật", s.hash_matches, "alert"],
      ["Khớp fingerprint", s.fingerprint_matches, "alert"],
    ];
    el("stat-cards").innerHTML = cards.map(([lbl, num, cls]) =>
      `<div class="card ${cls}"><div class="num">${num}</div><div class="lbl">${lbl}</div></div>`
    ).join("");
  } catch (e) { el("stat-cards").innerHTML = `<p class="muted">Lỗi: ${esc(e.message)}</p>`; }
}

// ── Realtime logs ───────────────────────────────────────────────────────────
async function loadLogs() {
  try {
    const { events } = await api("/api/logs/recent?limit=100");
    const rows = events.map(ev => {
      const ents = ev.infected_files && ev.infected_files.length
        ? ev.infected_files.map(f => esc(f.entity || "") + (f.label ? " (" + esc(f.label) + ")" : "")).join("<br>")
        : piiStr(ev.pii_types);
      return `<tr class="logrow" data-eid="${esc(ev.event_id)}" title="Click để xem chi tiết">
        <td>${esc(ev.timestamp)}</td>
        <td><span class="badge ${esc(ev.action)}">${esc(ev.action)}</span></td>
        <td>${esc(ev.host)}</td>
        <td>${esc((ev.path || "").slice(0, 50))}</td>
        <td>${ev.total_hits}</td>
        <td>${ents}</td>
      </tr>`;
    }).join("");
    el("logs-table").querySelector("tbody").innerHTML = rows || `<tr><td colspan="6" class="muted">Chưa có sự kiện</td></tr>`;
  } catch (e) { /* keep last view on transient error */ }
}

// ── Log detail modal ────────────────────────────────────────────────────────
function kvRow(k, v) { return `<tr><td>${esc(k)}</td><td>${v}</td></tr>`; }

function renderDetail(ev) {
  const matches = (ev.matches || []).map(m => `<tr>
      <td>${esc(m.type)}</td><td>${esc(m.method)}</td>
      <td>${m.score}</td><td>${m.start}</td><td>${m.end}</td>
    </tr>`).join("");
  const matchTable = matches
    ? `<h4>Matches (${ev.matches.length})</h4>
       <table class="detail"><thead><tr><th>Type</th><th>Method</th><th>Score</th><th>Start</th><th>End</th></tr></thead><tbody>${matches}</tbody></table>`
    : "";
  const infected = (ev.extra && ev.extra.infected_files || []).map(f => `<tr>
      <td>${esc(f.filename || "")}</td><td>${esc(f.label || "")}</td>
      <td>${esc(f.entity || "")}</td><td>${f.score == null ? "" : f.score}</td>
    </tr>`).join("");
  const infectedTable = infected
    ? `<h4>Infected files</h4>
       <table class="detail"><thead><tr><th>File</th><th>Label</th><th>Entity</th><th>Score</th></tr></thead><tbody>${infected}</tbody></table>`
    : "";

  el("modal-body").innerHTML = `
    <table class="kv">
      ${kvRow("Event ID", esc(ev.event_id))}
      ${kvRow("Thời gian", esc(ev.timestamp))}
      ${kvRow("Action", `<span class="badge ${esc(ev.action)}">${esc(ev.action)}</span>`)}
      ${kvRow("Host", esc(ev.host))}
      ${kvRow("Method", esc(ev.method))}
      ${kvRow("Path", `<code>${esc(ev.path)}</code>`)}
      ${kvRow("Tổng hits", `${ev.total_hits} (static: ${ev.static_replacements || 0}, ML: ${ev.ml_replacements || 0})`)}
      ${kvRow("PII types", piiStr(ev.pii_types))}
      ${kvRow("Client IP", esc(ev.client_ip || "—"))}
      ${kvRow("User-Agent", esc(ev.user_agent || "—"))}
    </table>
    ${matchTable}
    ${infectedTable}
    <p class="muted">Lưu ý: hệ thống không lưu nội dung prompt/giá trị PII gốc — chỉ metadata.</p>`;
  el("modal").classList.remove("hidden");
}

async function showDetail(eid) {
  if (!eid) return;
  try {
    const ev = await api("/api/logs/" + encodeURIComponent(eid));
    renderDetail(ev);
  } catch (e) { alert("Không tải được chi tiết: " + e.message); }
}

// Click delegation on the logs table + modal close handlers.
document.addEventListener("click", (e) => {
  const row = e.target.closest && e.target.closest("tr.logrow");
  if (row) { showDetail(row.dataset.eid); return; }
  if (e.target.id === "modal-close" || e.target.id === "modal") {
    el("modal").classList.add("hidden");
  }
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") el("modal").classList.add("hidden");
});

// ── Enroll ────────────────────────────────────────────────────────────────────
let lastPreview = null;
el("btn-preview").addEventListener("click", async () => {
  const f = el("enroll-file").files[0];
  if (!f) { alert("Chọn file trước"); return; }
  const fd = new FormData();
  fd.append("file", f);
  try {
    const pv = await api("/api/confidential/preview", { method: "POST", body: fd });
    lastPreview = pv;
    el("pv-name").textContent = pv.filename;
    el("pv-size").textContent = fmtBytes(pv.size);
    el("pv-sha").textContent = pv.sha256_prefix + "…";
    el("pv-chars").textContent = pv.char_count;
    el("pv-shingles").textContent = pv.shingle_count;
    el("pv-fp").textContent = pv.fingerprintable ? "Có" : "Không (chỉ dùng hash)";
    el("md-label").value = pv.suggested.label;
    el("md-severity").value = pv.suggested.severity;
    el("md-action").value = pv.suggested.action;
    el("md-threshold").value = pv.suggested.threshold;
    el("md-shingle").value = pv.suggested.shingle_size;
    el("preview-box").classList.remove("hidden");
    el("enroll-result").textContent = "";
  } catch (e) { alert("Preview lỗi: " + e.message); }
});

el("btn-enroll").addEventListener("click", async () => {
  const f = el("enroll-file").files[0];
  if (!f) { alert("Chọn lại file"); return; }
  const fd = new FormData();
  fd.append("file", f);
  fd.append("label", el("md-label").value);
  fd.append("severity", el("md-severity").value);
  fd.append("action", el("md-action").value);
  fd.append("threshold", el("md-threshold").value);
  fd.append("shingle_size", el("md-shingle").value);
  try {
    const r = await api("/api/confidential/enroll", { method: "POST", body: fd });
    el("enroll-result").textContent =
      `Đã enroll: hash=${r.added.hash}, fingerprint=${r.added.fingerprint || "—"}`;
  } catch (e) { el("enroll-result").textContent = "Lỗi: " + e.message; }
});

// ── Manage ────────────────────────────────────────────────────────────────────
async function loadHashes() {
  try {
    const { files } = await api("/api/confidential/hashes");
    el("hashes-table").querySelector("tbody").innerHTML = files.length ? files.map(h =>
      `<tr>
        <td>${esc(h.id)}</td><td>${esc(h.filename)}</td><td>${esc(h.label)}</td>
        <td>${esc(h.severity)}</td><td><span class="badge ${esc(h.action)}">${esc(h.action)}</span></td>
        <td><button class="danger" onclick="delHash('${esc(h.id)}')">Xoá</button></td>
      </tr>`).join("") : `<tr><td colspan="6" class="muted">Trống</td></tr>`;
  } catch (e) {}
}
async function loadFingerprints() {
  try {
    const { documents } = await api("/api/confidential/fingerprints");
    el("fps-table").querySelector("tbody").innerHTML = documents.length ? documents.map(d =>
      `<tr>
        <td>${esc(d.id)}</td><td>${esc(d.label)}</td><td>${esc(d.source_file)}</td>
        <td>${esc(d.threshold)}</td><td>${esc(d.shingle_size)}</td><td>${d.fingerprint_count}</td>
        <td><button class="danger" onclick="delFp('${esc(d.id)}')">Xoá</button></td>
      </tr>`).join("") : `<tr><td colspan="7" class="muted">Trống</td></tr>`;
  } catch (e) {}
}
async function delHash(id) {
  if (!confirm("Xoá hash " + id + "?")) return;
  try { await api("/api/confidential/hashes/" + encodeURIComponent(id), { method: "DELETE" }); loadHashes(); }
  catch (e) { alert("Lỗi: " + e.message); }
}
async function delFp(id) {
  if (!confirm("Xoá fingerprint " + id + "?")) return;
  try { await api("/api/confidential/fingerprints/" + encodeURIComponent(id), { method: "DELETE" }); loadFingerprints(); }
  catch (e) { alert("Lỗi: " + e.message); }
}

// ── Boot ───────────────────────────────────────────────────────────────────────
loadStats();
setInterval(() => {
  if (el("overview").classList.contains("active")) loadStats();
}, 5000);
