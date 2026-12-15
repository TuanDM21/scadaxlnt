// LOGO! 8 SCADA Dashboard – Frontend (JWT Auth + RBAC + Alarms + Historian + Admin)
const $ = (s) => document.querySelector(s);
const $$ = (s) => document.querySelectorAll(s);
const COLORS = ["#06b6d4", "#f59e0b", "#a78bfa", "#22c55e", "#ef4444", "#3b82f6", "#ec4899", "#84cc16"];
const TREND_POINTS = 400;
const TOKEN_KEY = "logo_scada_auth";

let auth = null;           // {access_token, refresh_token, user, persist}
let cfg = null;
let state = {};
let liveRuntime = {};
let activeAlarms = [];
let unlocked = false;
let soundEnabled = true;
let knownUnackedIds = new Set();
let trend = {};
let histSeries = {};
let ws = null;
let wsRetryTimer = null;
let activeView = "viewScada";

const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (m) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[m]));
const lbl = (k) => (cfg?.labels?.[k] || "");
const fmtTime = (ts) => ts ? new Date(ts * 1000).toLocaleString("vi-VN", { hour12: false }) : "–";
const fmtHr = (sec) => `${((sec || 0) / 3600).toFixed(2)} h`;

window.canOperate = () => auth?.user && (auth.user.role === "admin" || auth.user.role === "operator");
window.isUnlocked = () => unlocked;
const isAdmin = () => auth?.user?.role === "admin";

// ================================================================ JWT Storage & Fetch Wrapper
function loadStoredAuth() {
  try {
    const rawL = localStorage.getItem(TOKEN_KEY);
    if (rawL) return { ...JSON.parse(rawL), persist: true };
    const rawS = sessionStorage.getItem(TOKEN_KEY);
    if (rawS) return { ...JSON.parse(rawS), persist: false };
  } catch {}
  return null;
}

function saveAuth(data, persist = true) {
  auth = { ...data, persist };
  const raw = JSON.stringify({
    access_token: data.access_token,
    refresh_token: data.refresh_token,
    user: data.user,
  });
  if (persist) {
    localStorage.setItem(TOKEN_KEY, raw);
    sessionStorage.removeItem(TOKEN_KEY);
  } else {
    sessionStorage.setItem(TOKEN_KEY, raw);
    localStorage.removeItem(TOKEN_KEY);
  }
}

function clearAuth() {
  auth = null;
  unlocked = false;
  localStorage.removeItem(TOKEN_KEY);
  sessionStorage.removeItem(TOKEN_KEY);
  if (ws) { try { ws.onclose = null; ws.close(); } catch {} ws = null; }
  clearTimeout(wsRetryTimer);
}

let refreshPromise = null;
async function tryRefreshToken() {
  if (!auth?.refresh_token) return false;
  if (refreshPromise) return refreshPromise;
  refreshPromise = (async () => {
    try {
      const r = await fetch("/api/auth/refresh", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ refresh_token: auth.refresh_token }),
      });
      if (!r.ok) return false;
      const data = await r.json();
      saveAuth(data, auth.persist);
      return true;
    } catch {
      return false;
    } finally {
      refreshPromise = null;
    }
  })();
  return refreshPromise;
}

async function apiFetch(url, opts = {}, allowRetry = true) {
  const headers = { ...(opts.headers || {}) };
  if (auth?.access_token) headers["Authorization"] = `Bearer ${auth.access_token}`;
  const r = await fetch(url, { ...opts, headers });
  if (r.status === 401 && allowRetry) {
    if (await tryRefreshToken()) return apiFetch(url, opts, false);
    showLogin("Phiên đăng nhập đã hết hạn, vui lòng đăng nhập lại.");
    throw new Error("Unauthorized");
  }
  return r;
}

async function downloadAuthFile(url, fallbackName) {
  try {
    const r = await apiFetch(url);
    if (!r.ok) {
      const err = await r.json().catch(() => ({}));
      return toast(err.detail || "Không thể xuất tệp", true);
    }
    const blob = await r.blob();
    const cd = r.headers.get("Content-Disposition") || "";
    const m = /filename="([^"]+)"/.exec(cd);
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = m ? m[1] : fallbackName;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 2000);
    toast("Đã tải tệp xuống");
  } catch {}
}

// ================================================================ Login & Session UI
async function checkLoginHealth() {
  try {
    const d = await (await fetch("/api/health")).json();
    const el = $("#loginHealth");
    el.className = "health-strip " + (d.plc_connected ? "ok" : "");
    $("#loginHealthText").textContent = d.plc_connected
      ? "Máy chủ sẵn sàng · PLC LOGO! 8 đang trực tuyến"
      : "Máy chủ sẵn sàng · Đang chờ kết nối tới PLC…";
  } catch {
    $("#loginHealth").className = "health-strip bad";
    $("#loginHealthText").textContent = "Không kết nối được máy chủ SCADA";
  }
}

function showLogin(errMsg = "") {
  clearAuth();
  $("#appShell").classList.add("hidden");
  $("#loginScreen").classList.remove("hidden");
  const errEl = $("#loginErr");
  if (errMsg) { errEl.textContent = errMsg; errEl.classList.remove("hidden"); }
  else errEl.classList.add("hidden");
  checkLoginHealth();
}

$("#toggleLoginPw").onclick = () => {
  const inp = $("#loginPass");
  const show = inp.type === "password";
  inp.type = show ? "text" : "password";
  $("#toggleLoginPw").textContent = show ? "Ẩn" : "Hiện";
};

$("#loginForm").onsubmit = async (e) => {
  e.preventDefault();
  const btn = $("#loginSubmit");
  const errEl = $("#loginErr");
  errEl.classList.add("hidden");
  btn.disabled = true;
  btn.textContent = "Đang xác thực…";
  try {
    const r = await fetch("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: $("#loginUser").value.trim(),
        password: $("#loginPass").value,
      }),
    });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) {
      errEl.textContent = data.detail || "Đăng nhập thất bại";
      errEl.classList.remove("hidden");
      return;
    }
    $("#loginPass").value = "";
    saveAuth(data, $("#rememberMe").checked);
    await enterApp();
  } catch {
    errEl.textContent = "Không thể kết nối tới máy chủ";
    errEl.classList.remove("hidden");
  } finally {
    btn.disabled = false;
    btn.textContent = "Đăng nhập hệ thống";
  }
};

function applyRolePermissions() {
  const u = auth.user;
  $("#curUserName").textContent = u.username;
  const rb = $("#curUserRole");
  rb.textContent = u.role;
  rb.className = `badge ${u.role}`;
  $("#udFullName").textContent = u.full_name;
  $("#udUsername").textContent = `@${u.username} · ${u.role.toUpperCase()}`;

  $$(".admin-only").forEach((el) => el.classList.toggle("hidden", !isAdmin()));
  $$(".op-only").forEach((el) => el.classList.toggle("hidden", !window.canOperate()));
  $("#pwNotice").classList.toggle("hidden", !u.must_change_pw);

  if (!isAdmin() && activeView === "viewAdmin") switchTab("viewScada");
  applyLock();
}

$("#userChipBtn").onclick = (e) => {
  e.stopPropagation();
  $("#userDropdown").classList.toggle("hidden");
};
document.addEventListener("click", () => $("#userDropdown")?.classList.add("hidden"));

$("#logoutBtn").onclick = async () => {
  try {
    await apiFetch("/api/auth/logout", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refresh_token: auth?.refresh_token }),
    }, false);
  } catch {}
  showLogin();
};

// Change Password Modal
const openPwModal = () => {
  $("#pwForm").reset();
  $("#pwModal").classList.remove("hidden");
};
const closePwModal = () => $("#pwModal").classList.add("hidden");
$("#openPwModalBtn").onclick = $("#pwNoticeBtn").onclick = openPwModal;
$("#pwNoticeHide").onclick = () => $("#pwNotice").classList.add("hidden");
$("#closePwModal").onclick = $("#cancelPwBtn").onclick = closePwModal;

$("#pwForm").onsubmit = async (e) => {
  e.preventDefault();
  const old_password = $("#oldPwInput").value;
  const new_password = $("#newPwInput").value;
  if (new_password !== $("#newPwConfirm").value) {
    return toast("Mật khẩu xác nhận không khớp", true);
  }
  const r = await apiFetch("/api/auth/change-password", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ old_password, new_password }),
  });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) return toast(d.detail || "Không đổi được mật khẩu", true);
  saveAuth(d, auth.persist);
  applyRolePermissions();
  closePwModal();
  toast("Đã cập nhật mật khẩu mới");
};

// ================================================================ Sound & Fullscreen
function playAlarmBeep(critical = false) {
  if (!soundEnabled) return;
  try {
    const Ctx = window.AudioContext || window.webkitAudioContext;
    if (!Ctx) return;
    const ctx = new Ctx();
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = "sine";
    osc.frequency.setValueAtTime(critical ? 880 : 660, ctx.currentTime);
    if (critical) osc.frequency.setValueAtTime(620, ctx.currentTime + 0.16);
    gain.gain.setValueAtTime(0.08, ctx.currentTime);
    gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.35);
    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.start();
    osc.stop(ctx.currentTime + 0.36);
    setTimeout(() => ctx.close(), 500);
  } catch {}
}

$("#soundBtn").onclick = () => {
  soundEnabled = !soundEnabled;
  $("#soundBtn").textContent = soundEnabled ? "🔔" : "🔕";
  toast(soundEnabled ? "Đã bật âm cảnh báo" : "Đã tắt âm cảnh báo");
};

$("#fsBtn").onclick = () => {
  if (!document.fullscreenElement) document.documentElement.requestFullscreen?.();
  else document.exitFullscreen?.();
};

// ================================================================ Layout & Live Stream
const analogKeys = () => ["AI", "AQ", "AM"].flatMap((a) => Array.from({ length: cfg.counts[a] || 0 }, (_, i) => `${a}${i + 1}`));

function buildLayout() {
  const c = cfg.counts;
  $("#plcName").textContent = cfg.plc.name || "LOGO! 8";
  $("#plcIp").textContent = `${cfg.plc.ip}  ·  S7 TSAP ${cfg.plc.tsap_local}/${cfg.plc.tsap_remote}`;

  const faultInputs = new Set(
    Object.values(cfg.process?.devices || {}).map((d) => (d.fault || "").toUpperCase()).filter(Boolean)
  );
  const tiles = (area, n) =>
    Array.from({ length: n }, (_, i) => {
      const k = `${area}${i + 1}`;
      const isFlt = area === "I" && (faultInputs.has(k) || /^sự cố/i.test(lbl(k)));
      return `<div class="io ${isFlt ? "fault-ch" : ""}" id="t-${k}" title="${k} ${esc(lbl(k))}"><span class="led"></span>
        <div class="txt"><div class="key">${k}</div><div class="name">${esc(lbl(k)) || "&nbsp;"}</div></div></div>`;
    }).join("");
  $("#ioI").innerHTML = tiles("I", c.I);
  $("#ioQ").innerHTML = tiles("Q", c.Q);
  $("#ioM").innerHTML = Array.from({ length: c.M }, (_, i) => {
    const k = `M${i + 1}`;
    return `<div class="flag" id="t-${k}" title="${esc(lbl(k) || k)}">${k}</div>`;
  }).join("");

  const ctrlHtml = (cfg.controls || []).map((x, i) =>
    `<button class="ctrl" data-i="${i}" data-color="${x.color || "blue"}" disabled>
      <span class="ind"></span><span class="t">${esc(x.label)}</span>
      <span class="a">${esc(x.address)} · ${x.mode === "toggle" ? "Bật/Tắt" : "Nhấn xung"}</span></button>`).join("")
    || `<div class="muted">Chưa có nút nào – thêm trong Cài đặt.</div>`;
  $("#controls").innerHTML = ctrlHtml;
  $("#controlsMirror").innerHTML = ctrlHtml;

  const mkSp = (prefix) => (cfg.setpoints || []).map((x, i) =>
    `<div class="sp"><div><b>${esc(x.label)}</b> <span class="muted mono">${esc(x.address)}</span></div>
      <div class="cur mono" id="${prefix}-cur-${i}">–</div>
      <input type="number" id="${prefix}-in-${i}" min="${x.min ?? -32768}" max="${x.max ?? 32767}" placeholder="Giá trị" disabled />
      <button class="btn tiny" data-sp="${i}" data-pfx="${prefix}" disabled>Ghi</button></div>`).join("");
  $("#setpoints").innerHTML = mkSp("sp");
  $("#setpointsMirror").innerHTML = mkSp("spm");

  // Populate schedule target selector
  const devOpts = Object.entries(cfg.process?.devices || {})
    .filter(([, d]) => d.ctrl)
    .map(([, d]) => `<option value="${esc(d.ctrl)}">${esc(d.name)} (${esc(d.ctrl)})</option>`);
  const spOpts = (cfg.setpoints || []).map((s) => `<option value="${esc(s.address)}">${esc(s.label)} (${esc(s.address)})</option>`);
  $("#scAddr").innerHTML = [...devOpts, ...spOpts].join("");
  buildDevCtrlGrid();
  updateDevCtrlGrid();

  const akeys = analogKeys();
  $("#analog").innerHTML = akeys.map((k, i) => {
    const u = cfg.analog?.[k]?.unit || "";
    return `<div class="an"><div class="k"><span>${k}</span><span>${esc(lbl(k))}</span></div>
      <div class="v mono"><span id="av-${k}">–</span><small>${esc(u)}</small></div>
      <div class="bar"><div id="ab-${k}" style="background:${COLORS[i % COLORS.length]};width:0"></div></div></div>`;
  }).join("");
  $("#legend").innerHTML = akeys.map((k, i) => `<span><i style="background:${COLORS[i % COLORS.length]}"></i>${k}</span>`).join("");

  $("#iCount").textContent = `${c.I} kênh`;
  $("#qCount").textContent = `${c.Q} kênh`;
  $("#mCount").textContent = `${c.M} cờ`;
  applyLock();
  Scada.build(cfg);
}

function update(msg) {
  state = msg.state || {};
  liveRuntime = msg.runtime || liveRuntime;
  activeAlarms = msg.alarms || [];
  const s = state;

  const pill = $("#connPill");
  pill.className = "pill " + (s.connected ? (s.sim ? "sim" : "ok") : "bad");
  $("#connText").textContent = s.connected ? (s.sim ? "Giả lập" : "Đã kết nối") : "Mất kết nối";
  $("#latency").textContent = s.connected ? `${s.latency_ms} ms` : "–";
  $("#clock").textContent = s.time || "–";

  const banner = $("#banner");
  if (!s.connected && s.error) {
    banner.textContent = `⚠ Không kết nối được PLC: ${s.error} — đang tự động thử lại…`;
    banner.classList.remove("hidden");
  } else banner.classList.add("hidden");

  if (s.connected) {
    for (const a of ["I", "Q", "M"]) (s[a] || []).forEach((v, i) => $(`#t-${a}${i + 1}`)?.classList.toggle("on", !!v));
    (s.controls || []).forEach((v, i) =>
      $$(`.ctrl[data-i="${i}"]`).forEach((el) => el.classList.toggle("active", !!v))
    );
    (s.setpoints || []).forEach((v, i) => {
      ["sp", "spm"].forEach((pfx) => {
        const el = $(`#${pfx}-cur-${i}`);
        if (el) el.textContent = v ?? "–";
      });
    });
    for (const k of analogKeys()) {
      const a = k.replace(/\d+/, ""), idx = +k.replace(/\D+/, "") - 1;
      const v = s[a]?.[idx];
      if (v === undefined) continue;
      const sc = cfg.analog?.[k] || {}, min = sc.min ?? 0, max = sc.max ?? 1000;
      const avEl = $(`#av-${k}`), abEl = $(`#ab-${k}`);
      if (avEl) avEl.textContent = v;
      if (abEl) abEl.style.width = `${Math.max(0, Math.min(100, ((v - min) / (max - min)) * 100))}%`;
      (trend[k] ||= []).push(v);
      if (trend[k].length > TREND_POINTS) trend[k].shift();
    }
    if (activeView === "viewIO") drawTrend();
  }

  renderLog(msg.events || []);
  updateAlarmBanner();
  Scada.update(s, liveRuntime, activeAlarms);
  if (activeView === "viewControl") updateDevCtrlGrid();
  if (activeView === "viewReports") {
    renderRuntimeTable();
    drawRuntimeChart();
  }
}

function renderLog(ev) {
  const el = $("#log");
  if (!ev.length) { el.innerHTML = `<li class="empty">Chưa có sự kiện</li>`; return; }
  const tag = { I: "I", Q: "Q", M: "M", cmd: "LỆNH", err: "LỖI", sys: "HT", alm: "CB" };
  el.innerHTML = ev.map((e) =>
    `<li><span class="tm">${esc(e.t)}</span><span class="tag ${esc(e.kind)}">${tag[e.kind] || esc(e.kind)}</span><span>${esc(e.text)}</span></li>`
  ).join("");
}

function updateAlarmBanner() {
  const badge = $("#alarmBadge");
  const strip = $("#alarmStrip");
  if (!activeAlarms.length) {
    badge.classList.add("hidden");
    strip.classList.add("hidden");
    knownUnackedIds.clear();
    return;
  }
  const unacked = activeAlarms.filter((a) => !a.acked_at);
  badge.textContent = activeAlarms.length;
  badge.classList.remove("hidden");
  badge.classList.toggle("pulse", unacked.length > 0);

  for (const a of unacked) {
    if (!knownUnackedIds.has(a.id)) {
      knownUnackedIds.add(a.id);
      playAlarmBeep(a.severity === "critical");
    }
  }

  const top = unacked[0] || activeAlarms[0];
  strip.className = `alarm-strip ${top.severity === "critical" ? "" : "warning"}`;
  $("#asSeverity").textContent = top.severity === "critical" ? "KHẨN CẤP" : "CẢNH BÁO";
  $("#asTitle").textContent = top.title + (activeAlarms.length > 1 ? ` (+${activeAlarms.length - 1} cảnh báo khác)` : "");
  $("#asDetail").textContent = `${top.detail} · lúc ${fmtTime(top.triggered_at)}`;
  $("#asAckBtn").classList.toggle("hidden", !window.canOperate() || unacked.length === 0);
}

// ================================================================ Charts
function drawTrend() {
  const cv = $("#trend"), dpr = devicePixelRatio || 1;
  const w = cv.clientWidth, h = 200;
  if (!w) return;
  if (cv.width !== w * dpr) { cv.width = w * dpr; cv.height = h * dpr; }
  const g = cv.getContext("2d");
  g.setTransform(dpr, 0, 0, dpr, 0, 0);
  g.clearRect(0, 0, w, h);
  const keys = analogKeys().filter((k) => trend[k]?.length);
  let lo = Infinity, hi = -Infinity;
  keys.forEach((k) => trend[k].forEach((v) => { lo = Math.min(lo, v); hi = Math.max(hi, v); }));
  if (!isFinite(lo)) return;
  if (hi - lo < 10) { hi += 5; lo -= 5; }
  const pad = 30;
  g.strokeStyle = "#1e2732"; g.fillStyle = "#6b7887"; g.font = "11px JetBrains Mono"; g.lineWidth = 1;
  for (let i = 0; i <= 4; i++) {
    const y = 8 + ((h - 24) * i) / 4;
    g.beginPath(); g.moveTo(pad + 10, y); g.lineTo(w, y); g.stroke();
    g.fillText(Math.round(hi - ((hi - lo) * i) / 4), 0, y + 4);
  }
  keys.forEach((k) => {
    const arr = trend[k], i0 = analogKeys().indexOf(k);
    g.strokeStyle = COLORS[i0 % COLORS.length]; g.lineWidth = 2; g.beginPath();
    arr.forEach((v, i) => {
      const x = pad + 10 + ((w - pad - 10) * (i + TREND_POINTS - arr.length)) / (TREND_POINTS - 1);
      const y = 8 + (h - 24) * (1 - (v - lo) / (hi - lo));
      i ? g.lineTo(x, y) : g.moveTo(x, y);
    });
    g.stroke();
  });
}

function drawRuntimeChart() {
  const cv = $("#runtimeChart");
  const w = cv.clientWidth, h = 310, dpr = devicePixelRatio || 1;
  if (!w) return;
  if (cv.width !== w * dpr) { cv.width = w * dpr; cv.height = h * dpr; }
  const g = cv.getContext("2d");
  g.setTransform(dpr, 0, 0, dpr, 0, 0);
  g.clearRect(0, 0, w, h);

  const field = $("#rtChartRange").value || "total_sec";
  const devs = cfg?.process?.devices || {};
  const items = Object.keys(liveRuntime).map((id) => ({
    name: devs[id]?.name || id,
    hrs: (liveRuntime[id]?.[field] || 0) / 3600,
  }));
  if (!items.length) return;
  const maxHr = Math.max(0.1, ...items.map((x) => x.hrs));
  const rowH = Math.min(26, (h - 16) / items.length);
  const labelW = 122;

  g.font = "11.5px Inter";
  items.forEach((it, idx) => {
    const y = 10 + idx * rowH;
    g.fillStyle = "#9fb0c2";
    g.fillText(it.name.slice(0, 18), 0, y + 13);
    const barMax = w - labelW - 54;
    const bw = Math.max(3, (it.hrs / maxHr) * barMax);
    g.fillStyle = "#1b2430";
    g.fillRect(labelW, y + 3, barMax, 12);
    g.fillStyle = "#00a7b5";
    g.fillRect(labelW, y + 3, bw, 12);
    g.fillStyle = "#e6edf3";
    g.font = "11px JetBrains Mono";
    g.fillText(`${it.hrs.toFixed(2)}h`, labelW + barMax + 6, y + 13);
    g.font = "11.5px Inter";
  });
}

async function loadAndDrawHistorian() {
  const mins = +($("#histRange").value || 60);
  try {
    const r = await apiFetch(`/api/history/analog?minutes=${mins}`);
    if (r.ok) {
      histSeries = await r.json();
      drawHistorianChart();
    }
  } catch {}
}

function drawHistorianChart() {
  const cv = $("#histChart");
  const w = cv.clientWidth, h = 230, dpr = devicePixelRatio || 1;
  if (!w) return;
  if (cv.width !== w * dpr) { cv.width = w * dpr; cv.height = h * dpr; }
  const g = cv.getContext("2d");
  g.setTransform(dpr, 0, 0, dpr, 0, 0);
  g.clearRect(0, 0, w, h);

  const keys = Object.keys(histSeries).filter((k) => histSeries[k]?.length);
  if (!keys.length) {
    g.fillStyle = "#8593a3";
    g.font = "13px Inter";
    g.fillText("Đang thu thập dữ liệu lịch sử (lưu mẫu mỗi 5 giây)…", 20, h / 2);
    return;
  }
  let minT = Infinity, maxT = -Infinity, lo = Infinity, hi = -Infinity;
  keys.forEach((k) => histSeries[k].forEach(([t, v]) => {
    minT = Math.min(minT, t); maxT = Math.max(maxT, t);
    lo = Math.min(lo, v); hi = Math.max(hi, v);
  }));
  if (hi - lo < 10) { hi += 5; lo -= 5; }
  if (maxT - minT < 1) maxT = minT + 1;

  const padL = 42, padB = 24;
  g.strokeStyle = "#1e2732"; g.fillStyle = "#6b7887"; g.font = "11px JetBrains Mono";
  for (let i = 0; i <= 4; i++) {
    const y = 10 + ((h - padB - 14) * i) / 4;
    g.beginPath(); g.moveTo(padL, y); g.lineTo(w - 8, y); g.stroke();
    g.fillText(Math.round(hi - ((hi - lo) * i) / 4), 2, y + 4);
  }
  g.fillText(new Date(minT * 1000).toLocaleTimeString("vi-VN", { hour12: false }), padL, h - 5);
  g.fillText(new Date(maxT * 1000).toLocaleTimeString("vi-VN", { hour12: false }), w - 70, h - 5);

  keys.forEach((k, idx) => {
    g.strokeStyle = COLORS[idx % COLORS.length];
    g.lineWidth = 2;
    g.beginPath();
    histSeries[k].forEach(([t, v], i) => {
      const x = padL + ((t - minT) / (maxT - minT)) * (w - padL - 10);
      const y = 10 + (1 - (v - lo) / (hi - lo)) * (h - padB - 14);
      i ? g.lineTo(x, y) : g.moveTo(x, y);
    });
    g.stroke();
  });
}

// ================================================================ PLC Commands & Safety Lock
async function plcWrite(address, value, pulse_ms = null, duration_sec = null, force = false) {
  if (!window.canOperate()) {
    toast("Tài khoản Giám sát không có quyền gửi lệnh PLC", true);
    return false;
  }
  const r = await apiFetch("/api/write", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ address, value, pulse_ms, duration_sec, force }),
  });
  if (r.status === 409 && !force) {
    const d = await r.json().catch(() => ({}));
    if (confirm(`⚠️ ${d.detail}\n\nBạn có chắc chắn muốn BỎ QUA liên động để cưỡng bức gửi lệnh không?`)) {
      return plcWrite(address, value, pulse_ms, duration_sec, true);
    }
    return false;
  }
  if (!r.ok) {
    const d = await r.json().catch(() => ({}));
    toast(d.detail || "Lỗi ghi PLC", true);
    return false;
  }
  return true;
}
window.plcWrite = plcWrite;

async function handleCtrlClick(e) {
  const b = e.target.closest(".ctrl"); if (!b || b.disabled) return;
  const x = cfg.controls[+b.dataset.i];
  if (x.address.toUpperCase() === "V0.3" && !state.controls?.[+b.dataset.i]) {
    if (!confirm("Kích hoạt DỪNG KHẨN TỪ XA (V0.3 = 1)?")) return;
  }
  if (x.mode === "toggle") {
    const cur = state.controls?.[+b.dataset.i];
    if (await plcWrite(x.address, cur ? 0 : 1)) toast(`${x.label}: ${cur ? "TẮT" : "BẬT"}`);
  } else if (await plcWrite(x.address, 1, x.pulse_ms || 500)) toast(`Đã gửi xung: ${x.label}`);
}
$("#controls").addEventListener("click", handleCtrlClick);
$("#controlsMirror").addEventListener("click", handleCtrlClick);

async function handleSpClick(e) {
  const b = e.target.closest("[data-sp]"); if (!b || b.disabled) return;
  const i = +b.dataset.sp, pfx = b.dataset.pfx || "sp", x = cfg.setpoints[i];
  const inp = $(`#${pfx}-in-${i}`), v = parseInt(inp.value, 10);
  if (isNaN(v)) return toast("Nhập giá trị số", true);
  if (v < (x.min ?? -32768) || v > (x.max ?? 32767)) return toast(`Giá trị phải trong khoảng ${x.min}–${x.max}`, true);
  if (await plcWrite(x.address, v)) { toast(`${x.label} = ${v}`); inp.value = ""; }
}
$("#setpoints").addEventListener("click", handleSpClick);
$("#setpointsMirror").addEventListener("click", handleSpClick);

function applyLock() {
  const canOp = window.canOperate();
  if (!canOp) unlocked = false;
  const b = $("#lockBtn");
  b.textContent = !canOp ? "👁 Chỉ xem" : (unlocked ? "🔓 Đang mở khoá" : "🔒 Đã khoá");
  b.classList.toggle("unlocked", unlocked);
  $$(".ctrl, #setpoints input, #setpoints button, #setpointsMirror input, #setpointsMirror button, #allOffBtn")
    .forEach((el) => (el.disabled = !unlocked));
  $("#ctrlHint").textContent = !canOp
    ? "Tài khoản Giám sát chỉ có quyền xem"
    : (unlocked ? "Tự khoá lại sau 5 phút" : "Mở khoá để điều khiển");
  if (window.Scada) Scada.refreshInfo();
  if (cfg) updateDevCtrlGrid();
}

let lockTimer;
$("#lockBtn").onclick = () => {
  if (!window.canOperate()) return toast("Tài khoản Giám sát không có quyền mở khoá điều khiển", true);
  unlocked = !unlocked;
  applyLock();
  clearTimeout(lockTimer);
  if (unlocked) lockTimer = setTimeout(() => { unlocked = false; applyLock(); }, 5 * 60 * 1000);
};
$("#clearLog").onclick = () => renderLog([]);

// ================================================================ Tabs & Views
function switchTab(viewId) {
  activeView = viewId;
  $$(".tab").forEach((x) => x.classList.toggle("active", x.dataset.view === viewId));
  ["viewScada", "viewControl", "viewIO", "viewAlarms", "viewReports", "viewAdmin"].forEach((v) =>
    $("#" + v).classList.toggle("hidden", v !== viewId)
  );
  if (viewId === "viewControl") {
    updateDevCtrlGrid();
    loadSchedules();
  }
  if (viewId === "viewIO") drawTrend();
  if (viewId === "viewAlarms") loadAlarmsTable();
  if (viewId === "viewReports") {
    renderRuntimeTable();
    drawRuntimeChart();
    loadAndDrawHistorian();
    loadShiftNotes();
  }
  if (viewId === "viewAdmin" && isAdmin()) {
    loadUsersTable();
    loadAuditTable();
  }
}
$$(".tab").forEach((t) => (t.onclick = () => switchTab(t.dataset.view)));
$("#asJumpBtn").onclick = () => switchTab("viewAlarms");

// ================================================================ Tab 3: Alarms
async function loadAlarmsTable() {
  const activeOnly = $("#alarmFilter").value === "active";
  const r = await apiFetch(`/api/alarms?active_only=${activeOnly}`);
  if (!r.ok) return;
  const rows = await r.json();
  const tb = $("#alarmsTbody");
  if (!rows.length) {
    tb.innerHTML = `<tr><td colspan="8" class="muted" style="text-align:center;padding:28px">Không có cảnh báo nào</td></tr>`;
    return;
  }
  tb.innerHTML = rows.map((a) => {
    const active = !a.cleared_at;
    const ackHtml = a.acked_at
      ? `<span class="muted">${esc(a.acked_by)} · ${fmtTime(a.acked_at)}</span>`
      : `<span style="color:var(--amber)">Chưa xác nhận</span>`;
    const btn = !a.acked_at && window.canOperate()
      ? `<button class="btn tiny" data-ack="${a.id}">✓ Xác nhận</button>`
      : "";
    return `<tr>
      <td>${active ? `<b style="color:var(--red)">● ĐANG KÍCH HOẠT</b>` : `<span class="muted">Đã hết</span>`}</td>
      <td><span class="sev ${esc(a.severity)}">${esc(a.severity)}</span></td>
      <td><b>${esc(a.title)}</b></td>
      <td class="mono muted">${esc(a.detail)}</td>
      <td class="mono">${fmtTime(a.triggered_at)}</td>
      <td class="mono muted">${fmtTime(a.cleared_at)}</td>
      <td>${ackHtml}</td>
      <td>${btn}</td>
    </tr>`;
  }).join("");
}

$("#alarmFilter").onchange = loadAlarmsTable;
$("#alarmsTbody").addEventListener("click", async (e) => {
  const b = e.target.closest("[data-ack]"); if (!b) return;
  const r = await apiFetch(`/api/alarms/${b.dataset.ack}/ack`, { method: "POST" });
  if (r.ok) { toast("Đã xác nhận cảnh báo"); loadAlarmsTable(); }
});

async function ackAllAlarms() {
  const r = await apiFetch("/api/alarms/ack-all", { method: "POST" });
  if (r.ok) {
    toast("Đã xác nhận tất cả cảnh báo");
    if (activeView === "viewAlarms") loadAlarmsTable();
  }
}
$("#ackAllBtn").onclick = $("#asAckBtn").onclick = ackAllAlarms;

// ================================================================ Tab 4: Runtime, Maintenance & Notes
function isDevRunning(devId) {
  const addr = cfg?.process?.devices?.[devId]?.addr || "";
  const m = /^([IQM])(\d+)$/i.exec(addr.trim());
  if (!m || !state?.full) return false;
  return !!state.full[m[1].toUpperCase()]?.[+m[2] - 1];
}

function renderRuntimeTable() {
  const devs = cfg?.process?.devices || {};
  const ids = Object.keys(liveRuntime);
  const tb = $("#runtimeTbody");
  if (!ids.length) {
    tb.innerHTML = `<tr><td colspan="9" class="muted">Chưa có dữ liệu</td></tr>`;
    return;
  }
  tb.innerHTML = ids.map((id) => {
    const r = liveRuntime[id], d = devs[id] || { name: id, addr: "" };
    const on = isDevRunning(id);
    const mHr = (r.maint_sec || 0) / 3600;
    const lim = r.maint_limit_hr || 500;
    const pct = Math.min(100, Math.round((mHr / lim) * 100));
    const barCls = pct >= 100 ? "over" : pct >= 80 ? "warn" : "";
    const btn = window.canOperate()
      ? `<button class="btn tiny ghost" data-maint="${id}" data-lim="${lim}">🔧 Bảo trì</button>`
      : "";
    return `<tr>
      <td><b>${esc(d.name)}</b></td>
      <td class="mono">${esc(d.addr)}</td>
      <td>${on ? `<b style="color:var(--green)">● Đang chạy</b>` : `<span class="muted">Dừng</span>`}</td>
      <td class="mono">${fmtHr(r.today_sec)}</td>
      <td class="mono">${fmtHr(r.week_sec)}</td>
      <td class="mono"><b>${fmtHr(r.total_sec)}</b></td>
      <td class="mono">${r.starts} <span class="muted">(${r.today_starts} h.nay)</span></td>
      <td class="maint-cell">
        <div class="maint-top"><span class="mono">${mHr.toFixed(1)} / ${lim}h</span><span>${pct}%</span></div>
        <div class="maint-bar"><div class="${barCls}" style="width:${pct}%"></div></div>
      </td>
      <td>${btn}</td>
    </tr>`;
  }).join("");
}

$("#rtChartRange").onchange = drawRuntimeChart;
$("#histRange").onchange = loadAndDrawHistorian;
$("#reloadHistBtn").onclick = loadAndDrawHistorian;

// Maintenance Modal
$("#runtimeTbody").addEventListener("click", (e) => {
  const b = e.target.closest("[data-maint]"); if (!b) return;
  const id = b.dataset.maint;
  const name = cfg?.process?.devices?.[id]?.name || id;
  $("#maintDevId").value = id;
  $("#maintLimitInput").value = b.dataset.lim || 500;
  $("#maintModalTitle").textContent = `🔧 Bảo trì: ${name}`;
  $("#maintModal").classList.remove("hidden");
});
const closeMaint = () => $("#maintModal").classList.add("hidden");
$("#closeMaintModal").onclick = $("#cancelMaintBtn").onclick = closeMaint;

$("#maintForm").onsubmit = async (e) => {
  e.preventDefault();
  const id = $("#maintDevId").value;
  const r = await apiFetch(`/api/runtime/${id}/maintenance`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      note: $("#maintNoteInput").value,
      limit_hr: +$("#maintLimitInput").value,
    }),
  });
  if (!r.ok) return toast("Lỗi lưu bảo trì", true);
  const d = await r.json();
  if (d.runtime) liveRuntime[id] = d.runtime;
  renderRuntimeTable();
  closeMaint();
  toast("Đã đặt lại bộ đếm giờ bảo trì");
};

// Shift Notes
async function loadShiftNotes() {
  const r = await apiFetch("/api/notes");
  if (!r.ok) return;
  const notes = await r.json();
  const ul = $("#notesList");
  if (!notes.length) {
    ul.innerHTML = `<li class="muted" style="text-align:center;padding:20px">Chưa có ghi chú giao ca nào</li>`;
    return;
  }
  ul.innerHTML = notes.map((n) => `<li>
    <div class="note-meta">
      <span><span class="note-cat">[${esc(n.category)}]</span><b>${esc(n.full_name)}</b> (@${esc(n.username)})</span>
      <span class="mono">${fmtTime(n.ts)}</span>
    </div>
    <div>${esc(n.content)}</div>
  </li>`).join("");
}

$("#noteForm").onsubmit = async (e) => {
  e.preventDefault();
  const inp = $("#noteInput");
  const r = await apiFetch("/api/notes", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ category: $("#noteCat").value, content: inp.value }),
  });
  if (!r.ok) return toast("Không lưu được ghi chú", true);
  inp.value = "";
  toast("Đã lưu sổ giao ca");
  loadShiftNotes();
};

// CSV Export buttons
document.addEventListener("click", (e) => {
  const b = e.target.closest("[data-export]");
  if (b) downloadAuthFile(`/api/export/${b.dataset.export}`, `${b.dataset.export}.csv`);
});
$("#backupCfgBtn").onclick = () => downloadAuthFile("/api/backup/config", "logo_scada_config.json");

// ================================================================ Tab 5: Admin Users & Audit
async function loadUsersTable() {
  const r = await apiFetch("/api/users");
  if (!r.ok) return;
  const users = await r.json();
  $("#usersTbody").innerHTML = users.map((u) => {
    const isSelf = u.id === auth.user.id;
    return `<tr>
      <td><b>${esc(u.username)}</b><div class="muted" style="font-size:11.5px">${esc(u.full_name)}</div></td>
      <td>
        <select data-urole="${u.id}" class="w-auto" ${isSelf ? "disabled" : ""}>
          ${["viewer", "operator", "admin"].map((rl) => `<option value="${rl}" ${u.role === rl ? "selected" : ""}>${rl}</option>`).join("")}
        </select>
      </td>
      <td>${u.active ? `<span style="color:var(--green)">Hoạt động</span>` : `<span style="color:var(--red)">Đã khoá</span>`}</td>
      <td class="mono muted">${fmtTime(u.last_login)}</td>
      <td>
        <div class="row-gap">
          <button class="btn tiny ghost" data-upw="${u.id}" data-uname="${esc(u.username)}" title="Đặt lại mật khẩu">🔑</button>
          ${isSelf ? "" : `<button class="btn tiny ghost" data-utoggle="${u.id}" data-active="${u.active}">${u.active ? "Khoá" : "Mở"}</button>
          <button class="btn tiny ghost" data-udel="${u.id}" data-uname="${esc(u.username)}" style="color:#fca5a5">✕</button>`}
        </div>
      </td>
    </tr>`;
  }).join("");
}

$("#addUserForm").onsubmit = async (e) => {
  e.preventDefault();
  const r = await apiFetch("/api/users", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      username: $("#nuUser").value.trim(),
      full_name: $("#nuName").value.trim(),
      password: $("#nuPass").value,
      role: $("#nuRole").value,
    }),
  });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) return toast(d.detail || "Không tạo được tài khoản", true);
  $("#addUserForm").reset();
  toast(`Đã tạo tài khoản ${d.username}`);
  loadUsersTable();
  loadAuditTable();
};

$("#usersTbody").addEventListener("change", async (e) => {
  const sel = e.target.closest("[data-urole]"); if (!sel) return;
  const r = await apiFetch(`/api/users/${sel.dataset.urole}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ role: sel.value }),
  });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) { toast(d.detail || "Lỗi đổi vai trò", true); loadUsersTable(); return; }
  toast("Đã cập nhật phân quyền");
  loadAuditTable();
});

$("#usersTbody").addEventListener("click", async (e) => {
  const btnPw = e.target.closest("[data-upw]");
  if (btnPw) {
    const npw = prompt(`Nhập mật khẩu mới cho tài khoản '${btnPw.dataset.uname}' (tối thiểu 6 ký tự):`);
    if (!npw) return;
    const r = await apiFetch(`/api/users/${btnPw.dataset.upw}/reset-password`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ new_password: npw }),
    });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) return toast(d.detail || "Lỗi đặt lại mật khẩu", true);
    toast(`Đã đặt lại mật khẩu cho ${btnPw.dataset.uname}`);
    loadAuditTable();
    return;
  }
  const btnTg = e.target.closest("[data-utoggle]");
  if (btnTg) {
    const nextActive = !(Number(btnTg.dataset.active) === 1);
    const r = await apiFetch(`/api/users/${btnTg.dataset.utoggle}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ active: nextActive }),
    });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) return toast(d.detail || "Lỗi cập nhật", true);
    toast(nextActive ? "Đã mở khoá tài khoản" : "Đã khoá tài khoản & thu hồi phiên JWT");
    loadUsersTable();
    loadAuditTable();
    return;
  }
  const btnDel = e.target.closest("[data-udel]");
  if (btnDel) {
    if (!confirm(`Xoá vĩnh viễn tài khoản '${btnDel.dataset.uname}'?`)) return;
    const r = await apiFetch(`/api/users/${btnDel.dataset.udel}`, { method: "DELETE" });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) return toast(d.detail || "Không xoá được", true);
    toast("Đã xoá tài khoản");
    loadUsersTable();
    loadAuditTable();
  }
});

async function loadAuditTable() {
  const act = $("#auditFilter").value;
  const r = await apiFetch(`/api/audit?action=${encodeURIComponent(act)}&limit=200`);
  if (!r.ok) return;
  const rows = await r.json();
  $("#auditTbody").innerHTML = rows.map((a) => `<tr>
    <td class="mono muted">${fmtTime(a.ts)}</td>
    <td><b>${esc(a.username)}</b></td>
    <td><span class="badge ${esc(a.role)}">${esc(a.role)}</span></td>
    <td class="mono muted">${esc(a.ip)}</td>
    <td class="mono" style="color:${a.status === "fail" ? "var(--red)" : "var(--cyan)"}">${esc(a.action)}</td>
    <td>${esc(a.detail)}</td>
  </tr>`).join("");
}
$("#auditFilter").onchange = $("#reloadAuditBtn").onclick = loadAuditTable;

// ================================================================ Tab 1B: Remote Control & Scheduler
function isDevFault(devId) {
  const addr = cfg?.process?.devices?.[devId]?.fault || "";
  const m = /^([IQM])(\d+)$/i.exec(addr.trim());
  if (!m || !state?.full) return false;
  return !!state.full[m[1].toUpperCase()]?.[+m[2] - 1];
}

function buildDevCtrlGrid() {
  const el = $("#devCtrlGrid");
  if (!el || !cfg) return;
  const devs = cfg.process?.devices || {};
  const jogSec = +($("#jogDurSelect")?.value || 30);

  el.innerHTML = Object.entries(devs)
    .filter(([id]) => !id.startsWith("float"))
    .map(([id, d]) => {
      const ctrlAddr = (d.ctrl || "").toUpperCase();
      const fltAddr = (d.fault || "").toUpperCase();
      return `<div class="dcard" id="dc-card-${id}">
        <div class="dc-top">
          <div>
            <div class="dc-title">${esc(d.name)}</div>
            <div class="dc-sub mono">Ra: ${esc(d.addr)}${fltAddr ? ` · Lỗi: ${esc(fltAddr)}` : ""} · Lệnh: ${esc(ctrlAddr || "—")}</div>
          </div>
        </div>
        <div class="dc-tags">
          <span class="dc-pill" id="dc-q-${id}">○ PLC Dừng</span>
          ${fltAddr ? `<span class="dc-pill" id="dc-f-${id}">✓ ${esc(fltAddr)} OK</span>` : ""}
          <span class="dc-pill" id="dc-v-${id}">Web: TẮT (0)</span>
          <span class="dc-pill tmr hidden" id="dc-tmr-${id}"></span>
        </div>
        <div class="dc-btns">
          <button class="btn tiny" id="dc-bon-${id}" data-dcmd="on" data-addr="${esc(ctrlAddr)}" data-name="${esc(d.name)}">▶ Bật</button>
          <button class="btn tiny dc-jog-btn" id="dc-bjog-${id}" data-dcmd="jog" data-addr="${esc(ctrlAddr)}" data-name="${esc(d.name)}">⚡ ${jogSec}s</button>
          <button class="btn tiny" id="dc-boff-${id}" data-dcmd="off" data-addr="${esc(ctrlAddr)}" data-name="${esc(d.name)}">■ Tắt</button>
        </div>
      </div>`;
    }).join("");
}

function updateDevCtrlGrid() {
  if (!cfg) return;
  const devs = cfg.process?.devices || {};
  const canCtl = !!(window.canOperate() && unlocked);
  const jogSec = +($("#jogDurSelect")?.value || 30);
  const unmappedActive = [];

  for (const [id, d] of Object.entries(devs)) {
    if (id.startsWith("float")) continue;
    const qOn = isDevRunning(id);
    const fltOn = isDevFault(id);
    const vOn = !!state?.dev_ctrl?.[id];
    const ctrlAddr = (d.ctrl || "").toUpperCase();
    const fltAddr = (d.fault || "").toUpperCase();
    const rem = ctrlAddr ? state?.timers?.[ctrlAddr] : null;
    if (vOn && !qOn) unmappedActive.push(`${d.name} (${ctrlAddr} = 1 nhưng ${d.addr} vẫn = 0)`);

    const card = $(`#dc-card-${id}`);
    if (!card) continue;
    card.classList.toggle("q-on", qOn && !fltOn);
    card.classList.toggle("flt-on", fltOn);
    card.classList.toggle("v-on", vOn);

    const qEl = $(`#dc-q-${id}`);
    if (qEl) { qEl.textContent = qOn ? "● PLC ĐANG CHẠY" : "○ PLC Dừng"; qEl.classList.toggle("q-live", qOn); }
    const fEl = $(`#dc-f-${id}`);
    if (fEl && fltAddr) {
      fEl.textContent = fltOn ? `⚠ SỰ CỐ ${fltAddr}` : `✓ ${fltAddr} OK`;
      fEl.classList.toggle("flt-live", fltOn);
    }
    const vEl = $(`#dc-v-${id}`);
    if (vEl) { vEl.textContent = `Web: ${vOn ? "BẬT (1)" : "TẮT (0)"}`; vEl.classList.toggle("v-live", vOn); }
    const tEl = $(`#dc-tmr-${id}`);
    if (tEl) {
      if (rem) { tEl.textContent = `⏱ Tự tắt ${rem}s`; tEl.classList.remove("hidden"); }
      else tEl.classList.add("hidden");
    }
    const bOn = $(`#dc-bon-${id}`), bJog = $(`#dc-bjog-${id}`), bOff = $(`#dc-boff-${id}`);
    if (bOn) { bOn.classList.toggle("on-active", vOn); bOn.disabled = !(canCtl && ctrlAddr); }
    if (bJog) { bJog.textContent = `⚡ ${jogSec}s`; bJog.disabled = !(canCtl && ctrlAddr); }
    if (bOff) { bOff.disabled = !(canCtl && ctrlAddr); }
  }

  const diag = $("#niDiagBanner");
  if (diag) {
    if (unmappedActive.length > 0) {
      diag.innerHTML = `<b>ℹ️ PLC đã nhận lệnh vào bộ nhớ V</b> (${esc(unmappedActive.join(", "))}), nhưng rơ-le <code>Q</code> chưa đổi trạng thái vì <b>chương trình bên trong PLC (LOGO!Soft Comfort)</b> chưa nối khối <b>Network Input (NI)</b> của địa chỉ <code>V</code> này vào <code>Q</code>. Xem sơ đồ nối khối NI bên dưới (hoặc gửi file <code>.lsc</code> để mình nối sẵn giúp bạn).`;
      diag.classList.remove("hidden");
    } else {
      diag.classList.add("hidden");
    }
  }
}

$("#jogDurSelect").onchange = updateDevCtrlGrid;

$("#devCtrlGrid").addEventListener("click", async (e) => {
  const b = e.target.closest("[data-dcmd]"); if (!b || b.disabled) return;
  const { dcmd, addr, name } = b.dataset;
  const dur = +($("#jogDurSelect").value || 30);
  if (dcmd === "on") {
    if (await plcWrite(addr, 1)) toast(`Đã gửi lệnh BẬT ${name} (${addr} = 1)`);
  } else if (dcmd === "jog") {
    if (await plcWrite(addr, 1, null, dur)) toast(`${name}: chạy định thời ${dur}s (${addr})`);
  } else {
    if (await plcWrite(addr, 0)) toast(`Đã gửi lệnh TẮT ${name} (${addr} = 0)`);
  }
});

$("#allOffBtn").onclick = async () => {
  if (!confirm("Tắt toàn bộ 11 lệnh điều khiển tay từ Web (đưa V1.0..V2.2 về 0)?")) return;
  const r = await apiFetch("/api/control/all-off", { method: "POST" });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) return toast(d.detail || "Lỗi tắt lệnh tay", true);
  toast("Đã đưa toàn bộ lệnh tay về 0");
};

$("#testVBtn").onclick = async () => {
  const box = $("#testVRes");
  box.className = "test-v-res";
  box.textContent = "Đang kiểm tra ghi & đọc ngược trên vùng nhớ V63.7 của PLC…";
  box.classList.remove("hidden");
  const r = await apiFetch("/api/control/test-v", { method: "POST" });
  const d = await r.json().catch(() => ({}));
  if (!r.ok || !d.ok) {
    box.className = "test-v-res err";
    box.textContent = `✗ Không ghi được xuống PLC: ${d.detail || "Đối chiếu bit thất bại"}`;
    return;
  }
  box.textContent = `✓ Đường truyền ghi 2 chiều hoạt động tốt! Đã ghi & đọc đối chiếu thành công tại ${d.address} (phản hồi khứ hồi ${d.roundtrip_ms} ms, đã hoàn trả trạng thái gốc).`;
};

async function loadSchedules() {
  const r = await apiFetch("/api/schedules");
  if (!r.ok) return;
  const rows = await r.json();
  const tb = $("#schedTbody");
  if (!rows.length) {
    tb.innerHTML = `<tr><td colspan="7" class="muted" style="text-align:center;padding:22px">Chưa có lịch tự động nào</td></tr>`;
    return;
  }
  const actMap = {
    timed: (s) => `Chạy ${s.duration_sec}s rồi tự tắt`,
    on: () => "Bật giữ (V = 1)",
    off: () => "Tắt (V = 0)",
    word: (s) => `Ghi số = ${s.value}`,
  };
  tb.innerHTML = rows.map((s) => `<tr>
    <td class="mono"><b>${esc(s.time_hm)}</b></td>
    <td>${esc(s.name)}</td>
    <td class="mono">${esc(s.address)}</td>
    <td>${(actMap[s.action] || (() => s.action))(s)}</td>
    <td class="mono muted">${esc(s.last_run_slot || "Chưa chạy")}</td>
    <td><input type="checkbox" data-sctog="${s.id}" ${s.enabled ? "checked" : ""} ${window.canOperate() ? "" : "disabled"} style="width:auto" /></td>
    <td>${window.canOperate() ? `<button class="btn tiny ghost" data-scdel="${s.id}" style="color:#fca5a5">✕</button>` : ""}</td>
  </tr>`).join("");
}

$("#schedForm").onsubmit = async (e) => {
  e.preventDefault();
  const action = $("#scAction").value;
  const num = +$("#scVal").value;
  const r = await apiFetch("/api/schedules", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      name: $("#scName").value.trim(),
      time_hm: $("#scTime").value,
      address: $("#scAddr").value,
      action,
      value: action === "word" ? num : (action === "off" ? 0 : 1),
      duration_sec: action === "timed" ? Math.max(1, num) : 0,
    }),
  });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) return toast(d.detail || "Không tạo được lịch", true);
  $("#scName").value = "";
  toast("Đã thêm lịch điều khiển tự động");
  loadSchedules();
};

$("#schedTbody").addEventListener("change", async (e) => {
  const cb = e.target.closest("[data-sctog]"); if (!cb) return;
  await apiFetch(`/api/schedules/${cb.dataset.sctog}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ enabled: cb.checked }),
  });
  toast(cb.checked ? "Đã bật lịch hẹn giờ" : "Đã tạm dừng lịch hẹn giờ");
});

$("#schedTbody").addEventListener("click", async (e) => {
  const b = e.target.closest("[data-scdel]"); if (!b) return;
  await apiFetch(`/api/schedules/${b.dataset.scdel}`, { method: "DELETE" });
  toast("Đã xoá lịch");
  loadSchedules();
});

// ================================================================ Settings Drawer (Admin)
let draft;
function openSettings() {
  if (!isAdmin()) return;
  draft = structuredClone(cfg);
  $("#cfgName").value = draft.plc.name || "";
  $("#cfgIp").value = draft.plc.ip;
  $("#cfgTl").value = draft.plc.tsap_local;
  $("#cfgTr").value = draft.plc.tsap_remote;
  $("#cfgPoll").value = draft.plc.poll_ms;
  const max = { I: 24, Q: 20, M: 64, AI: 8, AQ: 8, AM: 16 };
  $("#cfgCounts").innerHTML = Object.keys(max).map((k) =>
    `<label>${k} (tối đa ${max[k]})<input type="number" min="0" max="${max[k]}" data-count="${k}" value="${draft.counts[k] ?? 0}" /></label>`).join("");
  renderLabelInputs();
  renderRows();
  $("#cfgProcess").innerHTML = Object.entries(draft.process?.devices || {}).map(([id, d]) => `<div class="proc-row">
    <input data-p="${id}" data-f="name" value="${esc(d.name)}" />
    <input data-p="${id}" data-f="addr" class="mono" value="${esc(d.addr)}" placeholder="Q1 / I13" />
    ${id.startsWith("float") ? "<span></span><span></span>" : `
      <input data-p="${id}" data-f="fault" class="mono" value="${esc(d.fault || "")}" placeholder="I1" />
      <input data-p="${id}" data-f="ctrl" class="mono" value="${esc(d.ctrl || "")}" placeholder="V1.0" />`}
  </div>`).join("");
  $("#drawer").classList.add("open");
  $("#drawerBg").classList.remove("hidden");
}

function renderLabelInputs() {
  const keys = ["I", "Q", "M", "AI", "AQ", "AM"].flatMap((a) => Array.from({ length: draft.counts[a] || 0 }, (_, i) => `${a}${i + 1}`));
  $("#cfgLabels").innerHTML = keys.map((k) => `<label><span>${k}</span><input data-label="${k}" value="${esc(draft.labels?.[k] || "")}" /></label>`).join("");
}

function renderRows() {
  $("#cfgAlarms").innerHTML = (draft.alarm_rules || []).map((x, i) => `<div class="alarm-edit">
    <input data-al="${i}" data-f="title" value="${esc(x.title)}" placeholder="Tên cảnh báo" />
    <input data-al="${i}" data-f="expr" class="mono" value="${esc(x.expr)}" placeholder="Q1 == 0 and Q2 == 0" />
    <input data-al="${i}" data-f="delay_sec" type="number" min="0" value="${x.delay_sec ?? 10}" title="Độ trễ (giây)" />
    <select data-al="${i}" data-f="severity">
      ${["critical", "warning", "info"].map((sv) => `<option value="${sv}" ${x.severity === sv ? "selected" : ""}>${sv}</option>`).join("")}
    </select>
    <button data-delal="${i}" title="Xoá">✕</button></div>`).join("");

  $("#cfgControls").innerHTML = (draft.controls || []).map((x, i) => `<div class="row-edit">
    <input data-c="${i}" data-f="label" value="${esc(x.label)}" placeholder="Tên nút" />
    <input data-c="${i}" data-f="address" class="mono" value="${esc(x.address)}" placeholder="V0.0" />
    <select data-c="${i}" data-f="mode"><option value="pulse" ${x.mode !== "toggle" ? "selected" : ""}>Nhấn xung</option><option value="toggle" ${x.mode === "toggle" ? "selected" : ""}>Bật/Tắt</option></select>
    <select data-c="${i}" data-f="color">${["green", "red", "blue", "amber"].map((c) => `<option ${x.color === c ? "selected" : ""}>${c}</option>`).join("")}</select>
    <button data-delc="${i}" title="Xoá">✕</button></div>`).join("");

  $("#cfgSetpoints").innerHTML = (draft.setpoints || []).map((x, i) => `<div class="row-edit">
    <input data-s="${i}" data-f="label" value="${esc(x.label)}" placeholder="Tên" />
    <input data-s="${i}" data-f="address" class="mono" value="${esc(x.address)}" placeholder="VW10" />
    <input data-s="${i}" data-f="min" type="number" value="${x.min ?? 0}" placeholder="Min" />
    <input data-s="${i}" data-f="max" type="number" value="${x.max ?? 32767}" placeholder="Max" />
    <button data-dels="${i}" title="Xoá">✕</button></div>`).join("");
}

$("#drawer").addEventListener("input", (e) => {
  const t = e.target, d = t.dataset;
  if (d.count) { draft.counts[d.count] = Math.max(0, +t.value || 0); renderLabelInputs(); }
  else if (d.label) { draft.labels ||= {}; t.value ? (draft.labels[d.label] = t.value) : delete draft.labels[d.label]; }
  else if (d.c !== undefined) draft.controls[+d.c][d.f] = t.value;
  else if (d.s !== undefined) draft.setpoints[+d.s][d.f] = ["min", "max"].includes(d.f) ? +t.value : t.value;
  else if (d.al !== undefined) draft.alarm_rules[+d.al][d.f] = d.f === "delay_sec" ? +t.value : t.value;
  else if (d.p) draft.process.devices[d.p][d.f] = t.value.trim();
});

$("#drawer").addEventListener("click", (e) => {
  const d = e.target.dataset;
  if (d.delc !== undefined) { draft.controls.splice(+d.delc, 1); renderRows(); }
  if (d.dels !== undefined) { draft.setpoints.splice(+d.dels, 1); renderRows(); }
  if (d.delal !== undefined) { draft.alarm_rules.splice(+d.delal, 1); renderRows(); }
});

$("#addAlarmRule").onclick = () => {
  (draft.alarm_rules ||= []).push({
    id: `rule_${Date.now()}`, title: "Cảnh báo mới", expr: "I3 == 1",
    delay_sec: 30, severity: "warning", enabled: true,
  });
  renderRows();
};
$("#addControl").onclick = () => { (draft.controls ||= []).push({ label: "Nút mới", address: "V0.0", mode: "pulse", color: "blue" }); renderRows(); };
$("#addSetpoint").onclick = () => { (draft.setpoints ||= []).push({ label: "Setpoint", address: "VW10", min: 0, max: 32767 }); renderRows(); };

const closeSettings = () => { $("#drawer").classList.remove("open"); $("#drawerBg").classList.add("hidden"); };
$("#settingsBtn").onclick = openSettings;
$("#closeDrawer").onclick = $("#cancelCfg").onclick = $("#drawerBg").onclick = closeSettings;

$("#saveCfg").onclick = async () => {
  Object.assign(draft.plc, {
    name: $("#cfgName").value, ip: $("#cfgIp").value.trim(),
    tsap_local: $("#cfgTl").value.trim(), tsap_remote: $("#cfgTr").value.trim(),
    poll_ms: Math.max(100, +$("#cfgPoll").value || 300),
  });
  const r = await apiFetch("/api/config", {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(draft),
  });
  if (!r.ok) {
    const err = await r.json().catch(() => ({}));
    return toast(err.detail || "Lỗi lưu cấu hình", true);
  }
  cfg = draft; trend = {}; buildLayout(); closeSettings(); toast("Đã lưu cấu hình");
};

// ================================================================ Toast & Authenticated WS
let toastT;
function toast(text, err = false) {
  const t = $("#toast"); t.textContent = text; t.className = "toast" + (err ? " err" : "");
  clearTimeout(toastT); toastT = setTimeout(() => t.classList.add("hidden"), 2800);
}
window.toast = toast;

function connectWS() {
  if (!auth?.access_token) return;
  if (ws) { try { ws.onclose = null; ws.close(); } catch {} }
  const proto = location.protocol === "https:" ? "wss" : "ws";
  ws = new WebSocket(`${proto}://${location.host}/ws?token=${encodeURIComponent(auth.access_token)}`);
  ws.onmessage = (e) => update(JSON.parse(e.data));
  ws.onclose = async (ev) => {
    if (!auth) return;
    if (ev.code === 4401) {
      if (await tryRefreshToken()) return connectWS();
      return showLogin("Phiên đăng nhập đã hết hiệu lực.");
    }
    $("#connPill").className = "pill bad";
    $("#connText").textContent = "Mất kết nối server";
    clearTimeout(wsRetryTimer);
    wsRetryTimer = setTimeout(connectWS, 2000);
  };
}

async function enterApp() {
  try {
    const [meRes, cRes, sRes] = await Promise.all([
      apiFetch("/api/auth/me"),
      apiFetch("/api/config"),
      apiFetch("/api/state"),
    ]);
    if (!meRes.ok || !cRes.ok || !sRes.ok) return showLogin();
    auth.user = await meRes.json();
    saveAuth(auth, auth.persist);
    cfg = await cRes.json();

    $("#loginScreen").classList.add("hidden");
    $("#appShell").classList.remove("hidden");
    applyRolePermissions();
    buildLayout();
    update(await sRes.json());
    connectWS();
  } catch {
    showLogin();
  }
}

// ================================================================ Boot
(async () => {
  addEventListener("resize", () => {
    if (activeView === "viewIO") drawTrend();
    if (activeView === "viewReports") { drawRuntimeChart(); drawHistorianChart(); }
  });
  const stored = loadStoredAuth();
  if (stored?.access_token) {
    auth = stored;
    await enterApp();
  } else {
    showLogin();
  }
})();
