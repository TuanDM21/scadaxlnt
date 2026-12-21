// LOGO! 8 SCADA Dashboard – UI/UX Pro Max Read-Only Monitoring Frontend
const $ = (s) => document.querySelector(s);
const $$ = (s) => document.querySelectorAll(s);
const COLORS = ["#06b6d4", "#22c55e", "#f59e0b", "#a78bfa", "#ef4444", "#3b82f6", "#ec4899", "#84cc16"];
const TREND_POINTS = 360;
const TOKEN_KEY = "logo_scada_auth";

const SVG_ICONS = {
  check: `<svg class="ico-xs" viewBox="0 0 24 24" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg>`,
  wrench: `<svg class="ico-xs" viewBox="0 0 24 24" aria-hidden="true"><path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76Z"/></svg>`,
  key: `<svg class="ico-xs" viewBox="0 0 24 24" aria-hidden="true"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg>`,
  trash: `<svg class="ico-xs" viewBox="0 0 24 24" aria-hidden="true"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg>`,
  close: `<svg class="ico-xs" viewBox="0 0 24 24" aria-hidden="true"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>`,
};

let auth = null;           // {access_token, refresh_token, user, persist}
let cfg = null;
let state = {};
let liveRuntime = {};
let activeAlarms = [];
let soundEnabled = true;
let trendPaused = false;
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

const canOperate = () => !!(auth?.user && (auth.user.role === "admin" || auth.user.role === "operator"));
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
    toast("Đã tải tệp báo cáo xuống");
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
      : "Máy chủ sẵn sàng · Đang chờ kết nối S7 tới PLC…";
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
  const initial = (u.full_name || u.username || "U").trim().charAt(0).toUpperCase();
  $("#curUserAvatar").textContent = initial;
  $("#curUserName").textContent = u.username;
  const rb = $("#curUserRole");
  rb.textContent = u.role;
  rb.className = `badge ${u.role}`;
  $("#udFullName").textContent = u.full_name;
  $("#udUsername").textContent = `@${u.username} · ${u.role.toUpperCase()}`;

  $$(".admin-only").forEach((el) => el.classList.toggle("hidden", !isAdmin()));
  $$(".op-only").forEach((el) => el.classList.toggle("hidden", !canOperate()));
  $("#pwNotice").classList.toggle("hidden", !u.must_change_pw);

  if (!isAdmin() && activeView === "viewAdmin") switchTab("viewScada");
}

$("#userChipBtn").onclick = (e) => {
  e.stopPropagation();
  const dd = $("#userDropdown");
  const open = dd.classList.toggle("hidden");
  $("#userChipBtn").setAttribute("aria-expanded", String(!open));
};
document.addEventListener("click", () => {
  $("#userDropdown")?.classList.add("hidden");
  $("#userChipBtn")?.setAttribute("aria-expanded", "false");
});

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

// Mobile Sidebar Drawer
const closeMobileSidebar = () => {
  $("#sidebar").classList.remove("open");
  $("#sidebarBackdrop").classList.add("hidden");
};
$("#menuToggleBtn").onclick = () => {
  const isOpen = $("#sidebar").classList.toggle("open");
  $("#sidebarBackdrop").classList.toggle("hidden", !isOpen);
};
$("#sidebarBackdrop").onclick = closeMobileSidebar;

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

// ================================================================ Sound, Fullscreen & Trend Pause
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
  $("#soundBtn").setAttribute("aria-pressed", String(soundEnabled));
  $("#soundIconOn").classList.toggle("hidden", !soundEnabled);
  $("#soundIconOff").classList.toggle("hidden", soundEnabled);
  toast(soundEnabled ? "Đã bật âm thanh cảnh báo" : "Đã tắt âm thanh cảnh báo");
};

$("#fsBtn").onclick = () => {
  if (!document.fullscreenElement) document.documentElement.requestFullscreen?.();
  else document.exitFullscreen?.();
};

$("#pauseTrendBtn").onclick = () => {
  trendPaused = !trendPaused;
  $("#pauseTrendBtn").setAttribute("aria-pressed", String(trendPaused));
  $("#pauseTrendLabel").textContent = trendPaused ? "Tiếp tục" : "Tạm dừng";
  if (!trendPaused && activeView === "viewIO") drawTrend();
};

// ================================================================ Layout & Live Stream
const analogKeys = () => ["AI", "AQ", "AM"].flatMap((a) => Array.from({ length: cfg.counts[a] || 0 }, (_, i) => `${a}${i + 1}`));

function buildLayout() {
  const c = cfg.counts;
  $("#plcName").textContent = cfg.plc.name || "LOGO! 8";
  $("#plcIp").textContent = `${cfg.plc.ip} · TSAP ${cfg.plc.tsap_local}/${cfg.plc.tsap_remote}`;

  const faultInputs = new Set(
    Object.values(cfg.process?.devices || {}).map((d) => (d.fault || "").toUpperCase()).filter(Boolean)
  );
  const tiles = (area, n) =>
    Array.from({ length: n }, (_, i) => {
      const k = `${area}${i + 1}`;
      const isFlt = area === "I" && (faultInputs.has(k) || /^sự cố/i.test(lbl(k)));
      return `<div class="io ${isFlt ? "fault-ch" : ""}" id="t-${k}" title="${k} ${esc(lbl(k))}">
        <span class="led"></span>
        <div class="txt"><div class="key">${k}</div><div class="name">${esc(lbl(k)) || "&nbsp;"}</div></div>
      </div>`;
    }).join("");

  $("#ioI").innerHTML = tiles("I", c.I);
  $("#ioQ").innerHTML = tiles("Q", c.Q);
  $("#ioM").innerHTML = Array.from({ length: c.M }, (_, i) => {
    const k = `M${i + 1}`;
    return `<div class="flag" id="t-${k}" title="${esc(lbl(k) || k)}">${k}</div>`;
  }).join("");

  const akeys = analogKeys();
  $("#analog").innerHTML = akeys.map((k, i) => {
    const u = cfg.analog?.[k]?.unit || "";
    return `<div class="an">
      <div class="k"><strong>${k}</strong><span>${esc(lbl(k))}</span></div>
      <div class="v mono"><span id="av-${k}">–</span><small>${esc(u)}</small></div>
      <div class="bar"><div id="ab-${k}" style="background:${COLORS[i % COLORS.length]};width:0"></div></div>
    </div>`;
  }).join("");
  $("#legend").innerHTML = akeys.map((k, i) => `<span><i style="background:${COLORS[i % COLORS.length]}"></i>${k}</span>`).join("");

  $("#iCount").textContent = `${c.I} kênh`;
  $("#qCount").textContent = `${c.Q} kênh`;
  $("#mCount").textContent = `${c.M} cờ`;
  Scada.build(cfg);
}

function update(msg) {
  state = msg.state || {};
  liveRuntime = msg.runtime || liveRuntime;
  activeAlarms = msg.alarms || [];
  const s = state;

  const statusKind = s.connected ? (s.sim ? "sim" : "ok") : "bad";
  const statusText = s.connected ? (s.sim ? "Chế độ Giả lập" : "Trực tuyến") : "Mất kết nối";

  $("#connPill").className = `pill ${statusKind}`;
  $("#connText").textContent = statusText;
  $("#topLiveDot").className = `live-dot ${statusKind}`;
  $("#topConnText").textContent = statusText;
  $("#clock").textContent = s.time || "–";
  $("#topClock").textContent = s.time || "–";
  if (s.cycles !== undefined) $("#scanCycles").textContent = Number(s.cycles).toLocaleString("vi-VN");

  const banner = $("#banner");
  if (!s.connected && s.error) {
    banner.textContent = `Mất kết nối PLC (${s.error}) — Hệ thống đang tự động kết nối lại…`;
    banner.classList.remove("hidden");
  } else {
    banner.classList.add("hidden");
  }

  if (s.connected) {
    for (const a of ["I", "Q", "M"]) {
      (s[a] || []).forEach((v, i) => $(`#t-${a}${i + 1}`)?.classList.toggle("on", !!v));
    }
    for (const k of analogKeys()) {
      const a = k.replace(/\d+/, ""), idx = +k.replace(/\D+/, "") - 1;
      const v = s[a]?.[idx];
      if (v === undefined) continue;
      const sc = cfg.analog?.[k] || {}, min = sc.min ?? 0, max = sc.max ?? 1000;
      const avEl = $(`#av-${k}`), abEl = $(`#ab-${k}`);
      if (avEl) avEl.textContent = v;
      if (abEl) abEl.style.width = `${Math.max(0, Math.min(100, ((v - min) / (max - min)) * 100))}%`;
      if (!trendPaused) {
        (trend[k] ||= []).push(v);
        if (trend[k].length > TREND_POINTS) trend[k].shift();
      }
    }
    if (activeView === "viewIO" && !trendPaused) drawTrend();
  }

  renderLog(msg.events || []);
  updateAlarmBanner();
  Scada.update(s, liveRuntime, activeAlarms);

  if (activeView === "viewReports") {
    renderRuntimeTable();
    drawRuntimeChart();
  }
}

function renderLog(ev) {
  const el = $("#log");
  if (!ev.length) { el.innerHTML = `<li class="empty">Chưa ghi nhận biến thiên sự kiện I/O</li>`; return; }
  const tag = { I: "I", Q: "Q", M: "M", err: "LỖI", sys: "HT", alm: "CB" };
  el.innerHTML = ev.map((e) =>
    `<li><span class="tm">${esc(e.t)}</span><span class="tag ${esc(e.kind)}">${tag[e.kind] || esc(e.kind)}</span><span>${esc(e.text)}</span></li>`
  ).join("");
}

function updateAlarmBanner() {
  const badge = $("#alarmBadge");
  const strip = $("#alarmStrip");
  const unacked = activeAlarms.filter((a) => !a.acked_at);
  const crits = activeAlarms.filter((a) => a.severity === "critical");

  $("#almKpiActive").textContent = activeAlarms.length;
  $("#almKpiUnacked").textContent = unacked.length;
  $("#almKpiCrit").textContent = crits.length;

  if (!activeAlarms.length) {
    badge.classList.add("hidden");
    strip.classList.add("hidden");
    knownUnackedIds.clear();
    return;
  }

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
  $("#asAckBtn").classList.toggle("hidden", !canOperate() || unacked.length === 0);
}

// ================================================================ Charts (Streaming Area & Load Bars)

function hexToRgba(hex, alpha) {
  const n = parseInt(hex.replace("#", ""), 16);
  return `rgba(${(n >> 16) & 255}, ${(n >> 8) & 255}, ${n & 255}, ${alpha})`;
}

function drawTrend() {
  const cv = $("#trend"), dpr = devicePixelRatio || 1;
  const w = cv.clientWidth, h = 210;
  if (!w) return;
  if (cv.width !== w * dpr || cv.height !== h * dpr) { cv.width = w * dpr; cv.height = h * dpr; }
  const g = cv.getContext("2d");
  g.setTransform(dpr, 0, 0, dpr, 0, 0);
  g.clearRect(0, 0, w, h);

  const keys = analogKeys().filter((k) => trend[k]?.length);
  let lo = Infinity, hi = -Infinity;
  keys.forEach((k) => trend[k].forEach((v) => { lo = Math.min(lo, v); hi = Math.max(hi, v); }));
  if (!isFinite(lo)) return;
  if (hi - lo < 10) { hi += 5; lo -= 5; }

  const padL = 42, padT = 10, padB = 18;
  const plotH = h - padT - padB;

  g.strokeStyle = "rgba(148, 163, 184, 0.13)";
  g.fillStyle = "#94a3b8";
  g.font = "11px 'Fira Code', monospace";
  g.lineWidth = 1;

  for (let i = 0; i <= 4; i++) {
    const y = padT + (plotH * i) / 4;
    g.beginPath(); g.moveTo(padL, y); g.lineTo(w - 6, y); g.stroke();
    g.fillText(Math.round(hi - ((hi - lo) * i) / 4), 2, y + 4);
  }

  keys.forEach((k) => {
    const arr = trend[k], i0 = analogKeys().indexOf(k);
    const col = COLORS[i0 % COLORS.length];
    const pts = arr.map((v, i) => ({
      x: padL + ((w - padL - 6) * (i + TREND_POINTS - arr.length)) / (TREND_POINTS - 1),
      y: padT + plotH * (1 - (v - lo) / (hi - lo)),
    }));
    if (!pts.length) return;

    if (pts.length > 1 && i0 < 2) {
      const grad = g.createLinearGradient(0, padT, 0, padT + plotH);
      grad.addColorStop(0, hexToRgba(col, 0.22));
      grad.addColorStop(1, hexToRgba(col, 0.0));
      g.fillStyle = grad;
      g.beginPath();
      g.moveTo(pts[0].x, padT + plotH);
      pts.forEach((p) => g.lineTo(p.x, p.y));
      g.lineTo(pts[pts.length - 1].x, padT + plotH);
      g.closePath();
      g.fill();
    }

    g.strokeStyle = col;
    g.lineWidth = 2;
    g.beginPath();
    pts.forEach((p, i) => (i ? g.lineTo(p.x, p.y) : g.moveTo(p.x, p.y)));
    g.stroke();
  });
}

function drawRuntimeChart() {
  const cv = $("#runtimeChart");
  const w = cv.clientWidth, h = 320, dpr = devicePixelRatio || 1;
  if (!w) return;
  if (cv.width !== w * dpr || cv.height !== h * dpr) { cv.width = w * dpr; cv.height = h * dpr; }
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
  const rowH = Math.min(27, (h - 14) / items.length);
  const labelW = 128;

  items.forEach((it, idx) => {
    const y = 8 + idx * rowH;
    g.fillStyle = "#cbd5e1";
    g.font = "12px 'Fira Sans', sans-serif";
    g.fillText(it.name.slice(0, 18), 2, y + 14);

    const barMax = Math.max(40, w - labelW - 58);
    const bw = Math.max(3, (it.hrs / maxHr) * barMax);

    g.fillStyle = "rgba(30, 41, 66, 0.85)";
    g.beginPath();
    g.roundRect(labelW, y + 4, barMax, 11, 4);
    g.fill();

    const grad = g.createLinearGradient(labelW, 0, labelW + bw, 0);
    grad.addColorStop(0, "#06b6d4");
    grad.addColorStop(1, "#22c55e");
    g.fillStyle = grad;
    g.beginPath();
    g.roundRect(labelW, y + 4, bw, 11, 4);
    g.fill();

    g.fillStyle = "#f8fafc";
    g.font = "11px 'Fira Code', monospace";
    g.fillText(`${it.hrs.toFixed(2)}h`, labelW + barMax + 7, y + 14);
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
  const w = cv.clientWidth, h = 240, dpr = devicePixelRatio || 1;
  if (!w) return;
  if (cv.width !== w * dpr || cv.height !== h * dpr) { cv.width = w * dpr; cv.height = h * dpr; }
  const g = cv.getContext("2d");
  g.setTransform(dpr, 0, 0, dpr, 0, 0);
  g.clearRect(0, 0, w, h);

  const keys = Object.keys(histSeries).filter((k) => histSeries[k]?.length);
  if (!keys.length) {
    g.fillStyle = "#94a3b8";
    g.font = "13px 'Fira Sans', sans-serif";
    g.fillText("Đang thu thập dữ liệu lịch sử vào SQLite (lưu mẫu tự động mỗi 5 giây)…", 20, h / 2);
    return;
  }
  let minT = Infinity, maxT = -Infinity, lo = Infinity, hi = -Infinity;
  keys.forEach((k) => histSeries[k].forEach(([t, v]) => {
    minT = Math.min(minT, t); maxT = Math.max(maxT, t);
    lo = Math.min(lo, v); hi = Math.max(hi, v);
  }));
  if (hi - lo < 10) { hi += 5; lo -= 5; }
  if (maxT - minT < 1) maxT = minT + 1;

  const padL = 44, padT = 10, padB = 24;
  const plotH = h - padT - padB;

  g.strokeStyle = "rgba(148, 163, 184, 0.13)";
  g.fillStyle = "#94a3b8";
  g.font = "11px 'Fira Code', monospace";
  for (let i = 0; i <= 4; i++) {
    const y = padT + (plotH * i) / 4;
    g.beginPath(); g.moveTo(padL, y); g.lineTo(w - 8, y); g.stroke();
    g.fillText(Math.round(hi - ((hi - lo) * i) / 4), 2, y + 4);
  }
  g.fillText(new Date(minT * 1000).toLocaleTimeString("vi-VN", { hour12: false }), padL, h - 6);
  g.fillText(new Date(maxT * 1000).toLocaleTimeString("vi-VN", { hour12: false }), Math.max(padL + 80, w - 72), h - 6);

  keys.forEach((k, idx) => {
    const col = COLORS[idx % COLORS.length];
    g.strokeStyle = col;
    g.lineWidth = 2;
    g.beginPath();
    histSeries[k].forEach(([t, v], i) => {
      const x = padL + ((t - minT) / (maxT - minT)) * (w - padL - 10);
      const y = padT + (1 - (v - lo) / (hi - lo)) * plotH;
      i ? g.lineTo(x, y) : g.moveTo(x, y);
    });
    g.stroke();
  });
}

$("#clearLog").onclick = () => renderLog([]);

// ================================================================ Navigation & Views
function switchTab(viewId) {
  activeView = viewId;
  closeMobileSidebar();

  let activeBtn = null;
  $$(".tab").forEach((x) => {
    const match = x.dataset.view === viewId;
    x.classList.toggle("active", match);
    if (match) activeBtn = x;
  });
  if (activeBtn) {
    $("#viewTitle").textContent = activeBtn.dataset.title || activeBtn.textContent.trim();
    $("#viewSubtitle").textContent = activeBtn.dataset.sub || "";
  }

  ["viewScada", "viewIO", "viewPlcConnections", "viewAlarms", "viewReports", "viewAdmin"].forEach((v) =>
    $("#" + v).classList.toggle("hidden", v !== viewId)
  );

  if (viewId === "viewIO") drawTrend();
  if (viewId === "viewPlcConnections") loadPlcConnections();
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

let loadingPlcConnections = false;
async function loadPlcConnections() {
  if (loadingPlcConnections) return;
  loadingPlcConnections = true;
  const status = $("#plcConnectionStatus");
  const table = $("#plcConnectionTable");
  try {
    const response = await apiFetch("/api/plc/connections", { cache: "no-store" });
    if (!response.ok) throw new Error("Không đọc được dữ liệu phiên TCP");
    const data = await response.json();
    $("#plcConnectionEndpoint").textContent = `PLC ${data.plc_ip} · TCP ${data.port}`;
    table.classList.toggle("hidden", data.connections.length === 0);
    $("#plcConnectionRows").innerHTML = data.connections.map((row) =>
      `<tr><td class="mono">${esc(row.source_ip)}</td><td class="mono">${row.source_port}</td><td>${esc(row.state)}</td></tr>`
    ).join("");
    if (data.status === "ready") {
      const established = data.connections.filter((row) => row.state === "ESTABLISHED").length;
      const updated = new Date(data.updated_at * 1000).toLocaleTimeString("vi-VN");
      status.textContent = `Đang kết nối: ${established} · Tổng phiên ghi nhận: ${data.connections.length} · Cập nhật lúc ${updated}`;
    } else if (data.status === "stale") {
      status.textContent = "Dữ liệu thiết bị mạng đã quá hạn.";
    } else {
      status.textContent = "Chưa đọc được dữ liệu từ thiết bị mạng.";
    }
  } catch {
    table.classList.add("hidden");
    status.textContent = "Không tải được danh sách kết nối PLC.";
  } finally {
    loadingPlcConnections = false;
  }
}

setInterval(() => {
  if (auth && activeView === "viewPlcConnections" && !document.hidden) loadPlcConnections();
}, 5000);

// ================================================================ View 3: Alarms
async function loadAlarmsTable() {
  const activeOnly = $("#alarmFilter").value === "active";
  const r = await apiFetch(`/api/alarms?active_only=${activeOnly}`);
  if (!r.ok) return;
  const rows = await r.json();
  const tb = $("#alarmsTbody");
  if (!rows.length) {
    tb.innerHTML = `<tr><td colspan="8" class="muted" style="text-align:center;padding:30px">Hệ thống hoạt động ổn định — Không có cảnh báo nào</td></tr>`;
    return;
  }
  tb.innerHTML = rows.map((a) => {
    const active = !a.cleared_at;
    const ackHtml = a.acked_at
      ? `<span class="muted">${esc(a.acked_by)} · ${fmtTime(a.acked_at)}</span>`
      : `<span style="color:var(--amber);font-weight:600">Chưa xác nhận</span>`;
    const btn = !a.acked_at && canOperate()
      ? `<button class="btn tiny" data-ack="${a.id}">${SVG_ICONS.check}<span>Xác nhận</span></button>`
      : "";
    return `<tr>
      <td>${active ? `<b style="color:#f87171">ĐANG KÍCH HOẠT</b>` : `<span class="muted">Đã kết thúc</span>`}</td>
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

// ================================================================ View 4: Runtime, Maintenance & Shift Notes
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
    tb.innerHTML = `<tr><td colspan="9" class="muted">Chưa có dữ liệu giờ vận hành</td></tr>`;
    return;
  }
  tb.innerHTML = ids.map((id) => {
    const r = liveRuntime[id], d = devs[id] || { name: id, addr: "" };
    const on = isDevRunning(id);
    const mHr = (r.maint_sec || 0) / 3600;
    const lim = r.maint_limit_hr || 500;
    const pct = Math.min(100, Math.round((mHr / lim) * 100));
    const barCls = pct >= 100 ? "over" : pct >= 80 ? "warn" : "";
    const btn = canOperate()
      ? `<button class="btn tiny ghost" data-maint="${id}" data-lim="${lim}">${SVG_ICONS.wrench}<span>Bảo trì</span></button>`
      : "";
    return `<tr>
      <td><b>${esc(d.name)}</b></td>
      <td class="mono">${esc(d.addr)}</td>
      <td>${on ? `<span class="status-pill-on">Đang chạy</span>` : `<span class="muted">Dừng</span>`}</td>
      <td class="mono">${fmtHr(r.today_sec)}</td>
      <td class="mono">${fmtHr(r.week_sec)}</td>
      <td class="mono"><b>${fmtHr(r.total_sec)}</b></td>
      <td class="mono">${r.starts} <span class="muted">(${r.today_starts} h.nay)</span></td>
      <td class="maint-cell">
        <div class="maint-top"><span class="mono">${mHr.toFixed(1)} / ${lim}h</span><span class="mono">${pct}%</span></div>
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
  $("#maintModalTitle").textContent = `Ghi nhận bảo trì: ${name}`;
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
  if (!r.ok) return toast("Lỗi lưu thông tin bảo trì", true);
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
    ul.innerHTML = `<li class="muted" style="text-align:center;padding:22px">Chưa có ghi chú bàn giao ca nào</li>`;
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

// CSV Export & Config Backup
document.addEventListener("click", (e) => {
  const b = e.target.closest("[data-export]");
  if (b) downloadAuthFile(`/api/export/${b.dataset.export}`, `${b.dataset.export}.csv`);
});
$("#backupCfgBtn").onclick = () => downloadAuthFile("/api/backup/config", "logo_scada_config.json");

// ================================================================ View 5: Admin Users & Audit
async function loadUsersTable() {
  const r = await apiFetch("/api/users");
  if (!r.ok) return;
  const users = await r.json();
  $("#usersTbody").innerHTML = users.map((u) => {
    const isSelf = u.id === auth.user.id;
    return `<tr>
      <td><b>${esc(u.username)}</b><div class="muted" style="font-size:11.5px">${esc(u.full_name)}</div></td>
      <td>
        <select data-urole="${u.id}" class="w-auto" aria-label="Vai trò của ${esc(u.username)}" ${isSelf ? "disabled" : ""}>
          ${["viewer", "operator", "admin"].map((rl) => `<option value="${rl}" ${u.role === rl ? "selected" : ""}>${rl}</option>`).join("")}
        </select>
      </td>
      <td>${u.active ? `<span style="color:#4ade80;font-weight:600">Hoạt động</span>` : `<span style="color:#f87171;font-weight:600">Đã khoá</span>`}</td>
      <td class="mono muted">${fmtTime(u.last_login)}</td>
      <td>
        <div class="row-gap">
          <button class="btn tiny ghost icon-btn" data-upw="${u.id}" data-uname="${esc(u.username)}" aria-label="Đặt lại mật khẩu cho ${esc(u.username)}" title="Đặt lại mật khẩu">${SVG_ICONS.key}</button>
          ${isSelf ? "" : `<button class="btn tiny ghost" data-utoggle="${u.id}" data-active="${u.active}">${u.active ? "Khoá" : "Mở"}</button>
          <button class="btn tiny ghost icon-btn" data-udel="${u.id}" data-uname="${esc(u.username)}" aria-label="Xoá tài khoản ${esc(u.username)}" title="Xoá tài khoản" style="color:#fca5a5">${SVG_ICONS.trash}</button>`}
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
    <td class="mono" style="color:${a.status === "fail" ? "#f87171" : "var(--cyan)"}">${esc(a.action)}</td>
    <td>${esc(a.detail)}</td>
  </tr>`).join("");
}
$("#auditFilter").onchange = $("#reloadAuditBtn").onclick = loadAuditTable;

// ================================================================ Settings Drawer (Admin, Read-Only Mapping)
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
  renderAlarmRuleRows();
  $("#cfgProcess").innerHTML = Object.entries(draft.process?.devices || {}).map(([id, d]) => `<div class="proc-row">
    <input data-p="${id}" data-f="name" value="${esc(d.name)}" />
    <input data-p="${id}" data-f="addr" class="mono" value="${esc(d.addr)}" placeholder="Q1 / I13" />
    ${id.startsWith("float") ? "<span></span>" : `<input data-p="${id}" data-f="fault" class="mono" value="${esc(d.fault || "")}" placeholder="I1" />`}
  </div>`).join("");
  $("#drawer").classList.add("open");
  $("#drawerBg").classList.remove("hidden");
}

function renderLabelInputs() {
  const keys = ["I", "Q", "M", "AI", "AQ", "AM"].flatMap((a) => Array.from({ length: draft.counts[a] || 0 }, (_, i) => `${a}${i + 1}`));
  $("#cfgLabels").innerHTML = keys.map((k) => `<label><span>${k}</span><input data-label="${k}" value="${esc(draft.labels?.[k] || "")}" /></label>`).join("");
}

function renderAlarmRuleRows() {
  $("#cfgAlarms").innerHTML = (draft.alarm_rules || []).map((x, i) => `<div class="alarm-edit">
    <input data-al="${i}" data-f="title" value="${esc(x.title)}" placeholder="Tên cảnh báo" />
    <input data-al="${i}" data-f="expr" class="mono" value="${esc(x.expr)}" placeholder="Q1 == 0 and Q2 == 0" />
    <input data-al="${i}" data-f="delay_sec" type="number" min="0" value="${x.delay_sec ?? 10}" title="Độ trễ (giây)" />
    <select data-al="${i}" data-f="severity">
      ${["critical", "warning", "info"].map((sv) => `<option value="${sv}" ${x.severity === sv ? "selected" : ""}>${sv}</option>`).join("")}
    </select>
    <button type="button" data-delal="${i}" aria-label="Xoá luật cảnh báo" title="Xoá">${SVG_ICONS.close}</button>
  </div>`).join("");
}

$("#drawer").addEventListener("input", (e) => {
  const t = e.target, d = t.dataset;
  if (d.count) { draft.counts[d.count] = Math.max(0, +t.value || 0); renderLabelInputs(); }
  else if (d.label) { draft.labels ||= {}; t.value ? (draft.labels[d.label] = t.value) : delete draft.labels[d.label]; }
  else if (d.al !== undefined) draft.alarm_rules[+d.al][d.f] = d.f === "delay_sec" ? +t.value : t.value;
  else if (d.p) draft.process.devices[d.p][d.f] = t.value.trim();
});

$("#drawer").addEventListener("click", (e) => {
  const btn = e.target.closest("[data-delal]");
  if (btn) {
    draft.alarm_rules.splice(+btn.dataset.delal, 1);
    renderAlarmRuleRows();
  }
});

$("#addAlarmRule").onclick = () => {
  (draft.alarm_rules ||= []).push({
    id: `rule_${Date.now()}`, title: "Cảnh báo mới", expr: "I3 == 1",
    delay_sec: 30, severity: "warning", enabled: true,
  });
  renderAlarmRuleRows();
};

const closeSettings = () => { $("#drawer").classList.remove("open"); $("#drawerBg").classList.add("hidden"); };
$("#settingsBtn").onclick = openSettings;
$("#closeDrawer").onclick = $("#cancelCfg").onclick = $("#drawerBg").onclick = closeSettings;

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") {
    closeSettings();
    closePwModal();
    closeMaint();
    closeMobileSidebar();
  }
});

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
  cfg = draft; trend = {}; buildLayout(); closeSettings(); toast("Đã lưu cấu hình hệ thống");
};

// ================================================================ Toast & Authenticated WS
let toastT;
function toast(text, err = false) {
  const t = $("#toast");
  t.textContent = text;
  t.className = "toast" + (err ? " err" : "");
  clearTimeout(toastT);
  toastT = setTimeout(() => t.classList.add("hidden"), 2800);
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
    $("#topLiveDot").className = "live-dot bad";
    $("#topConnText").textContent = "Mất kết nối server";
    clearTimeout(wsRetryTimer);
    wsRetryTimer = setTimeout(connectWS, 2000);
  };
}

async function enterApp() {
  let sData;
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
    sData = await sRes.json();
  } catch {
    return showLogin();
  }

  $("#loginScreen").classList.add("hidden");
  $("#appShell").classList.remove("hidden");
  try {
    applyRolePermissions();
    buildLayout();
    update(sData);
  } catch (err) {
    console.error("UI render error:", err);
    toast(`Lỗi hiển thị giao diện: ${err.message || err}`, true);
  }
  connectWS();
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
