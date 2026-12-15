// Sơ đồ công nghệ Trạm XLNT – SVG động, cập nhật theo trạng thái PLC
(() => {
  const NS = "http://www.w3.org/2000/svg";
  let devs = {};            // id -> {name, addr, ctrl}
  let onSince = {};
  let prevOn = {};
  let selected = null;
  let lastState = null;
  let lastRuntime = {};
  let lastAlarms = [];

  // ------------------------------------------------------------ shape helpers
  const tankPath = (x, y, w, h) =>
    `M${x},${y + 46} Q${x},${y + 20} ${x + w * 0.18},${y + 18} L${x + w * 0.34},${y + 9} Q${x + w / 2},${y - 3} ${x + w * 0.66},${y + 9}
     L${x + w * 0.82},${y + 18} Q${x + w},${y + 20} ${x + w},${y + 46} L${x + w},${y + h - 24} Q${x + w},${y + h} ${x + w - 24},${y + h}
     L${x + 24},${y + h} Q${x},${y + h} ${x},${y + h - 24} Z`;

  function tankFill(id, x, y, w, h) {
    const d = tankPath(x, y, w, h);
    const ribs = [0.35, 0.55, 0.75].map((f) => `<line x1="${x + 4}" x2="${x + w - 4}" y1="${y + h * f}" y2="${y + h * f}" class="rib"/>`).join("");
    return `<g class="tank-fill">
      <clipPath id="clip-${id}"><path d="${d}"/></clipPath>
      <path d="${d}" class="tank-bg"/>
      <g clip-path="url(#clip-${id})">
        <rect id="lvl-${id}" class="water" x="${x}" y="${y}" width="${w}" height="${h}" style="transform:translateY(${h * 0.6}px)" data-h="${h}"/>
        <g class="bubbles" id="bub-${id}">${bubbles(x + 18, y + h - 24, w - 36, h * 0.52)}</g>
      </g>
      ${ribs}
    </g>`;
  }

  function tankFrame(x, y, w, h, label) {
    return `<g class="tank-frame">
      <path d="${tankPath(x, y, w, h)}" class="tank-line"/>
      ${label ? `<text x="${x + w / 2}" y="${y + h - 13}" class="tank-label">${label}</text>` : ""}
    </g>`;
  }

  function basinFill(id, x, y, w, h) {
    return `<g class="tank-fill">
      <clipPath id="clip-${id}"><rect x="${x}" y="${y}" width="${w}" height="${h - 2}" rx="26"/></clipPath>
      <rect x="${x}" y="${y}" width="${w}" height="${h}" rx="28" class="tank-bg basin-bg"/>
      <g clip-path="url(#clip-${id})">
        <rect id="lvl-${id}" class="water" x="${x}" y="${y}" width="${w}" height="${h}" style="transform:translateY(${h * 0.6}px)" data-h="${h}"/>
        <g class="bubbles" id="bub-${id}">${bubbles(x + 36, y + h - 14, w - 72, h * 0.68)}</g>
      </g>
    </g>`;
  }

  function basinFrame(x, y, w, h, label, labelY) {
    const d = `M${x},${y} V${y + h - 28} Q${x},${y + h} ${x + 28},${y + h} H${x + w - 28} Q${x + w},${y + h} ${x + w},${y + h - 28} V${y}`;
    return `<g class="tank-frame">
      <path d="${d}" class="basin-line"/>
      ${label ? `<text x="${x + w / 2}" y="${labelY ?? y + h + 30}" class="tank-label big">${label}</text>` : ""}
    </g>`;
  }

  function bubbles(x, y, w, rise) {
    let s = "";
    for (let i = 0; i < 12; i++) {
      const bx = x + ((i * 37) % Math.max(20, w)), r = 2 + (i % 3), d = (i * 0.37) % 2.4;
      s += `<circle cx="${bx}" cy="${y}" r="${r}" style="--rise:${-rise}px;animation-delay:${d}s"/>`;
    }
    return s;
  }

  function pipe(d, kind, flow = []) {
    return `<g class="pipe ${kind}" data-flow="${flow.join(",")}">
      <path d="${d}" class="p-out"/><path d="${d}" class="p-in"/><path d="${d}" class="p-flow"/></g>`;
  }

  const devTagText = (id, faulted = false) => {
    const d = devs[id] || {};
    if (faulted && d.fault) return `⚠ LỖI ${d.fault}`;
    return d.fault ? `${d.addr} · ${d.fault}` : (d.addr || "");
  };

  const devLabel = (id, x, y, anchor = "middle") =>
    `<text x="${x}" y="${y}" text-anchor="${anchor}" class="dev-name">${devs[id]?.name || id}</text>
     <text x="${x}" y="${y + 14}" text-anchor="${anchor}" class="dev-addr" id="addr-${id}">${devTagText(id)}</text>`;

  const led = (x, y) => `<circle cx="${x}" cy="${y}" r="5.5" class="led"/>`;

  const impeller = (cx, cy, r) =>
    `<g class="spin" style="transform-origin:${cx}px ${cy}px">
      <circle cx="${cx}" cy="${cy}" r="${r}" class="imp-ring"/>
      ${[0, 120, 240].map((a) => `<path d="M${cx},${cy} L${cx + r * 0.88},${cy - r * 0.24}" transform="rotate(${a} ${cx} ${cy})" class="imp-blade"/>`).join("")}
    </g>`;

  // bơm chìm
  function subPump(id, cx, cy, lx, ly, anchor = "middle") {
    return `<g class="dev" data-dev="${id}" id="dev-${id}">
      <rect x="${cx - 34}" y="${cy - 52}" width="68" height="82" fill="transparent"/>
      <path d="M${cx - 15},${cy - 30} Q${cx - 15},${cy - 50} ${cx},${cy - 50} Q${cx + 15},${cy - 50} ${cx + 15},${cy - 30}" class="handle"/>
      <rect x="${cx - 22}" y="${cy - 31}" width="44" height="7" rx="2" class="flange"/>
      <rect x="${cx - 17}" y="${cy - 24}" width="34" height="48" rx="8" class="body"/>
      <line x1="${cx - 6}" x2="${cx - 6}" y1="${cy - 20}" y2="${cy + 20}" class="stripe"/>
      <line x1="${cx + 6}" x2="${cx + 6}" y1="${cy - 20}" y2="${cy + 20}" class="stripe"/>
      <rect x="${cx + 20}" y="${cy - 25}" width="10" height="20" rx="2" class="cable"/>
      ${impeller(cx, cy + 1, 8.5)}
      ${led(cx + 14, cy - 39)}
      ${lx !== null ? devLabel(id, lx ?? cx, ly ?? cy + 44, anchor) : ""}
    </g>`;
  }

  // bơm ly tâm trục ngang (flip=true: đầu hút bên phải cho Bơm Rửa Màng)
  function hPump(id, cx, cy, flip = false) {
    const vx = flip ? cx + 30 : cx - 30;
    const bx = flip ? cx - 48 : cx - 12;
    const ledX = flip ? cx - 42 : cx + 42;
    return `<g class="dev" data-dev="${id}" id="dev-${id}">
      <rect x="${cx - 58}" y="${cy - 40}" width="116" height="80" fill="transparent"/>
      <rect x="${cx - 50}" y="${cy + 22}" width="100" height="7" rx="2" class="base"/>
      <rect x="${bx}" y="${cy - 19}" width="60" height="38" rx="6" class="body"/>
      ${[0, 1, 2, 3, 4].map((i) => `<line x1="${bx + 10 + i * 10}" x2="${bx + 10 + i * 10}" y1="${cy - 15}" y2="${cy + 15}" class="stripe"/>`).join("")}
      <circle cx="${vx}" cy="${cy}" r="21" class="volute"/>
      ${impeller(vx, cy, 13)}
      ${led(ledX, cy - 27)}
      ${devLabel(id, cx, cy + 46)}
    </g>`;
  }

  // máy thổi khí
  function blower(id, cx, cy) {
    return `<g class="dev" data-dev="${id}" id="dev-${id}">
      <rect x="${cx - 45}" y="${cy - 62}" width="90" height="110" fill="transparent"/>
      <circle cx="${cx}" cy="${cy - 44}" r="15" class="gauge"/>
      <rect x="${cx - 36}" y="${cy - 25}" width="72" height="42" rx="9" class="body"/>
      ${[0, 1, 2].map((i) => `<line x1="${cx - 26}" x2="${cx + 26}" y1="${cy - 13 + i * 10}" y2="${cy - 13 + i * 10}" class="stripe"/>`).join("")}
      <rect x="${cx - 32}" y="${cy + 17}" width="64" height="11" rx="2" class="base"/>
      <g class="spin fan" style="transform-origin:${cx}px ${cy - 44}px">
        ${[0, 90, 180, 270].map((a) => `<path d="M${cx},${cy - 44} q4,-9 0,-12" transform="rotate(${a} ${cx} ${cy - 44})" class="imp-blade"/>`).join("")}
      </g>
      ${led(cx + 31, cy - 33)}
      ${devLabel(id, cx, cy + 45)}
    </g>`;
  }

  // phao báo mức
  function float(id, cx, cy, lx, ly, anchor = "middle") {
    return `<g class="dev float" data-dev="${id}" id="dev-${id}">
      <rect x="${cx - 18}" y="${cy - 18}" width="36" height="36" fill="transparent"/>
      <g class="bob" style="transform-origin:${cx}px ${cy - 10}px">
        <line x1="${cx}" y1="${cy - 15}" x2="${cx}" y2="${cy - 6}" class="cable-line"/>
        <path d="M${cx},${cy - 7} c7,0 10,8 7,15 c-2,4 -12,4 -14,0 c-3,-7 0,-15 7,-15z" class="bob-body"/>
      </g>
      ${devLabel(id, lx ?? cx, ly ?? cy - 30, anchor)}
    </g>`;
  }

  // ------------------------------------------------------------ full diagram
  function svg() {
    return `<svg viewBox="0 0 1640 810" xmlns="${NS}" id="scadaSvg">
    <defs>
      <filter id="glow" x="-50%" y="-50%" width="200%" height="200%">
        <feGaussianBlur stdDeviation="3.5" result="b"/>
        <feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge>
      </filter>
    </defs>

    <!-- 1. Khung nhà Trạm XLNT T1 -->
    <path d="M1036,320 L1320,172 L1604,320" class="house"/>
    <path d="M1062,350 V684 H1576 V350" class="house"/>
    <text x="1320" y="714" class="tank-label big house-label">Trạm XLNT T1</text>

    <!-- 2. Ống thông bể + nền bể & lớp nước -->
    ${pipe("M530,138 H595", "water link", [])}
    ${pipe("M530,456 H595", "water link", ["pump_dh"])}
    ${basinFill("hg", 36, 600, 248, 155)}
    ${tankFill("dh", 330, 70, 200, 245)}
    ${tankFill("bun", 595, 70, 200, 245)}
    ${tankFill("tk", 330, 380, 200, 245)}
    ${tankFill("hk", 595, 380, 200, 245)}
    ${basinFill("mbr", 835, 475, 195, 150)}
    ${tankFill("hc", 1475, 516, 80, 128)}

    <!-- 3. Đường ống nước (hiển thị cả phần ống đứng trong bể) -->
    ${pipe("M124,666 V634 H163 M202,666 V634 H163 M163,634 V44 H462 V126", "water", ["pump_hg1", "pump_hg2"])}
    ${pipe("M436,204 V24 H296 V356 H456 V448", "water", ["pump_dh"])}
    ${pipe("M718,506 V360 H850 V528", "water", ["pump_hk"])}
    ${pipe("M864,572 V24 H695 V132", "water", ["pump_bun"])}
    ${pipe("M962,508 V480 H1080 V606 H1089 M1080,536 H1214 V606 H1224", "water", ["pump_hm1", "pump_hm2"])}
    ${pipe("M1110,584 V556 H1198 M1245,584 V556 H1198 M1198,556 V744 H1594 V754", "water", ["pump_hm1", "pump_hm2"])}
    ${pipe("M1475,606 H1461", "water", ["pump_rm"])}
    ${pipe("M1440,584 V500 H984 V508", "water", ["pump_rm"])}
    ${pipe("M1527,494 H1594 V744", "water dose", ["pump_dl"])}

    <!-- 4. Đường ống khí (nhánh chính + sục khí đáy bể) -->
    ${pipe("M1155,366 V350 H1220 M1285,366 V350 H1220 M1220,350 V338 H408", "air", ["blower1", "blower2"])}
    ${pipe("M408,338 V572 M764,338 V572 M1016,338 V586 H892", "air", ["blower1", "blower2"])}

    <!-- 5. Thành bể & module màng MBR -->
    ${basinFrame(36, 600, 248, 155, "Hố Gom", 786)}
    ${tankFrame(330, 70, 200, 245, "BỂ ĐIỀU HÒA")}
    ${tankFrame(595, 70, 200, 245, "BỂ BÙN")}
    ${tankFrame(330, 380, 200, 245, "BỂ THIẾU KHÍ")}
    ${tankFrame(595, 380, 200, 245, "BỂ HIẾU KHÍ")}
    ${basinFrame(835, 475, 195, 150, "BỂ MBR", 684)}
    ${tankFrame(1475, 516, 80, 128, "")}
    <text x="1515" y="666" class="dev-name" text-anchor="middle">Bể hóa chất</text>

    <g class="membrane">
      <rect x="888" y="508" width="114" height="66" rx="4"/>
      <rect x="892" y="513" width="106" height="7" class="mb-bar"/>
      <rect x="892" y="562" width="106" height="7" class="mb-bar"/>
      ${Array.from({ length: 10 }, (_, i) => `<line x1="${901 + i * 10}" x2="${901 + i * 10}" y1="524" y2="558"/>`).join("")}
    </g>

    <!-- 6. Thiết bị & cảm biến phao -->
    ${subPump("pump_hg1", 124, 698, 88, 620)}
    ${subPump("pump_hg2", 202, 698, 236, 620)}
    ${float("float_hg", 70, 722, 76, 682)}

    ${subPump("pump_dh", 436, 236, 410, 234, "end")}
    ${float("float_dh", 482, 200, 480, 164)}

    ${subPump("pump_hk", 718, 538, 690, 536, "end")}
    ${float("float_hk", 648, 480, 648, 444)}

    ${float("float_mbr_h", 924, 490, 926, 448)}
    ${float("float_mbr_l", 960, 598, 984, 642)}
    <g transform="translate(864 592) scale(.56) translate(-864 -592)">
      ${subPump("pump_bun", 864, 592, null)}
    </g>
    <g class="dev-lbl-proxy" data-dev="pump_bun" id="lbl-pump_bun">
      ${devLabel("pump_bun", 864, 642)}
    </g>

    ${blower("blower1", 1155, 424)}
    ${blower("blower2", 1285, 424)}
    ${hPump("pump_hm1", 1140, 606, false)}
    ${hPump("pump_hm2", 1275, 606, false)}
    ${hPump("pump_rm", 1410, 606, true)}

    <g class="dev" data-dev="pump_dl" id="dev-pump_dl">
      <rect x="1493" y="472" width="44" height="46" fill="transparent"/>
      <rect x="1504" y="483" width="22" height="22" rx="5" class="body"/>
      <rect x="1499" y="505" width="32" height="7" rx="2" class="flange"/>
      ${impeller(1515, 494, 7)}
      ${led(1533, 480)}
      ${devLabel("pump_dl", 1515, 452)}
    </g>

    <!-- 7. Xả ra môi trường & chú thích -->
    <g class="env">
      <path d="M1594,756 c8,10 10,16 10,20 a10,10 0 0 1 -20,0 c0,-4 2,-10 10,-20z"/>
    </g>
    <text x="1594" y="798" class="tank-label env-label">Môi Trường</text>

    <g class="legend-svg" transform="translate(1380 18)">
      <line x1="0" x2="34" y1="8" y2="8" class="lg-air"/><text x="44" y="12">Ống dẫn khí</text>
      <line x1="0" x2="34" y1="28" y2="28" class="lg-water"/><text x="44" y="32">Ống dẫn nước</text>
      <circle cx="17" cy="48" r="6" class="lg-on"/><text x="44" y="52">Đang chạy / Phao báo (I13–I17)</text>
      <circle cx="17" cy="68" r="6" class="lg-off"/><text x="44" y="72">Dừng</text>
      <circle cx="17" cy="88" r="6" class="lg-flt"/><text x="44" y="92">Sự cố quá tải (I1–I12)</text>
    </g>
    </svg>`;
  }

  // ------------------------------------------------------------ state helpers
  function val(state, addr) {
    const m = /^([IQM])(\d+)$/i.exec((addr || "").trim());
    if (!m || !state?.full) return null;
    return state.full[m[1].toUpperCase()]?.[+m[2] - 1] ?? null;
  }
  const isOn = (id) => !!val(lastState, devs[id]?.addr);
  const isFault = (id) => !!val(lastState, devs[id]?.fault);
  const setLevel = (id, frac) => {
    const r = document.getElementById(`lvl-${id}`);
    if (r) r.style.transform = `translateY(${(+r.dataset.h) * (1 - frac)}px)`;
  };
  const fmtDur = (ms) => {
    const s = Math.floor(ms / 1000), h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60);
    return `${h ? h + "h " : ""}${m}m ${s % 60}s`;
  };

  // ------------------------------------------------------------ public API
  function build(cfg) {
    devs = cfg.process?.devices || {};
    document.getElementById("scadaStage").innerHTML = svg();
    document.querySelectorAll("#scadaSvg [data-dev]").forEach((g) =>
      g.addEventListener("click", (e) => { e.stopPropagation(); select(g.dataset.dev); }));
    document.getElementById("scadaSvg").addEventListener("click", () => select(null));
    if (lastState) update(lastState, lastRuntime, lastAlarms);
  }

  function update(state, runtime = {}, alarms = []) {
    lastState = state;
    lastRuntime = runtime || lastRuntime;
    lastAlarms = alarms || [];
    const ok = !!state?.connected;
    document.getElementById("scadaStage").classList.toggle("offline", !ok);
    if (!ok) return;
    const alarmTargets = new Set(lastAlarms.map((a) => a.target).filter(Boolean));
    const now = Date.now();
    for (const id of Object.keys(devs)) {
      const on = isOn(id), flt = isFault(id);
      const el = document.getElementById(`dev-${id}`);
      el?.classList.toggle("on", on && !flt);
      el?.classList.toggle("fault", flt);
      el?.classList.toggle("alarm", flt || alarmTargets.has(id));
      const lb = document.getElementById(`lbl-${id}`);
      lb?.classList.toggle("on", on && !flt);
      lb?.classList.toggle("fault", flt);
      const ad = document.getElementById(`addr-${id}`);
      if (ad) ad.textContent = devTagText(id, flt);
      if (on && !prevOn[id]) onSince[id] = now;
      if (!on) delete onSince[id];
      prevOn[id] = on;
    }
    document.querySelectorAll("#scadaSvg .pipe").forEach((p) => {
      const ids = p.dataset.flow ? p.dataset.flow.split(",") : [];
      p.classList.toggle("on", ids.some(isOn));
    });
    const air = isOn("blower1") || isOn("blower2");
    ["tk", "hk", "mbr"].forEach((t) => document.getElementById(`bub-${t}`)?.classList.toggle("on", air));

    setLevel("hg", isOn("float_hg") ? 0.72 : 0.32);
    setLevel("dh", isOn("float_dh") ? 0.68 : 0.34);
    setLevel("tk", isOn("float_hk") ? 0.66 : 0.48);
    setLevel("hk", isOn("float_hk") ? 0.66 : 0.48);
    setLevel("mbr", isOn("float_mbr_h") ? 0.82 : isOn("float_mbr_l") ? 0.56 : 0.24);
    setLevel("bun", 0.42);
    setLevel("hc", 0.56);

    renderKpis();
    if (selected) renderInfo();
  }

  function renderKpis() {
    const pumps = Object.keys(devs).filter((k) => k.startsWith("pump_") || k.startsWith("blower"));
    const run = pumps.filter(isOn).length;
    const faulted = pumps.filter(isFault);
    const fltKpi = faulted.length
      ? [`⚠ ${faulted.length} lỗi: ${faulted.map((k) => devs[k].fault).join(", ")}`, "crit"]
      : ["An toàn (0 sự cố)", "ok"];
    const blowers = ["blower1", "blower2"].filter(isOn).map((k) => devs[k].name).join(", ") || "Đang dừng";
    const mbr = isOn("float_mbr_h")
      ? ["Mức cao (I17=1)", "warn"]
      : isOn("float_mbr_l")
      ? [isOn("pump_hm1") || isOn("pump_hm2") ? "Đủ nước · Đang hút xả" : "Đủ nước (I16=1)", "ok"]
      : ["Mức thấp / Cạn (I16=0)", "warn"];
    const hg = isOn("float_hg") ? ["Có nước (I13=1)", "ok"] : ["Mức thấp (I13=0)", ""];
    const k = [
      ["Thiết bị đang chạy", `${run}/${pumps.length}`, run ? "ok" : ""],
      ["Bảo vệ quá tải (I1–I12)", fltKpi[0], fltKpi[1]],
      ["Máy thổi khí", blowers, /Đang dừng/.test(blowers) ? "warn" : "ok"],
      ["Phao Hố Gom (I13)", hg[0], hg[1]],
      ["Bể Màng MBR (I16/I17)", mbr[0], mbr[1]],
    ];
    document.getElementById("kpis").innerHTML = k.map(([t, v, c]) =>
      `<div class="kpi ${c}"><span>${t}</span><b>${v}</b></div>`).join("");
  }

  let renderedId = null;

  function select(id) {
    selected = id;
    document.querySelectorAll("#scadaSvg .dev").forEach((g) => g.classList.toggle("sel", g.dataset.dev === id));
    renderInfo(true);
  }

  function renderInfo(rebuild = false) {
    const box = document.getElementById("devInfo");
    if (!selected || !devs[selected]) {
      renderedId = null;
      box.classList.add("hidden");
      return;
    }
    const d = devs[selected], on = isOn(selected), isFloat = selected.startsWith("float");
    const st = isFloat ? (on ? "TÁC ĐỘNG (mức cao)" : "Không tác động") : on ? "ĐANG CHẠY" : "DỪNG";
    const ctrlVal = lastState?.dev_ctrl?.[selected];
    const tmrRem = d.ctrl ? lastState?.timers?.[d.ctrl.toUpperCase()] : null;
    const hasPerm = typeof window.canOperate === "function" ? window.canOperate() : true;
    const isUnl = typeof window.isUnlocked === "function" ? window.isUnlocked() : false;
    const canCtl = !!(d.ctrl && hasPerm && isUnl);
    const lockMsg = !hasPerm ? "Tài khoản Giám sát không có quyền điều khiển" : "Mở khoá điều khiển để thao tác";

    if (rebuild || renderedId !== selected) {
      renderedId = selected;
      const ctrlBlock = isFloat ? "" : d.ctrl
        ? `<div class="row"><span>Lệnh Web (${d.ctrl})</span><b id="di-cmd">–</b></div>
           <div class="btns">
             <button class="btn tiny" id="di-btn-on" data-cmd="1">▶ Bật</button>
             <button class="btn tiny" id="di-btn-jog" data-cmd="1" data-dur="10">⚡ 10s</button>
             <button class="btn tiny" id="di-btn-off" data-cmd="0">■ Tắt</button>
           </div>
           <div class="muted small" id="di-lock"></div>`
        : `<div class="muted small">Chưa gán bit điều khiển (V) – vào Cài đặt › Sơ đồ công nghệ.</div>`;
      box.innerHTML = `<div class="ih"><b>${d.name}</b><button class="x" id="infoClose">✕</button></div>
        <div class="row"><span>Địa chỉ PLC</span><b class="mono">${d.addr}${d.fault ? ` · Lỗi ${d.fault}` : ""}</b></div>
        <div class="row"><span>Ngõ ra PLC</span><b id="di-st">–</b></div>
        ${d.fault ? `<div class="row"><span>Tín hiệu sự cố (${d.fault})</span><b id="di-flt">–</b></div>` : ""}
        <div class="row hidden" id="di-since-row"><span>Chạy phiên này</span><b id="di-since">–</b></div>
        ${!isFloat ? `<div class="row"><span>Hôm nay / Tổng</span><b class="mono" id="di-rt">–</b></div>
        <div class="row"><span>Số lần khởi động</span><b class="mono" id="di-starts">–</b></div>` : ""}
        ${ctrlBlock}`;
      box.classList.remove("hidden");
      box.querySelector("#infoClose").onclick = () => select(null);
      box.querySelectorAll("[data-cmd]").forEach((b) => (b.onclick = async () => {
        const dur = b.dataset.dur ? +b.dataset.dur : null;
        if (await plcWrite(d.ctrl, +b.dataset.cmd, null, dur)) {
          toast(`${d.name}: ${dur ? `Chạy thử ${dur}s` : (+b.dataset.cmd ? "BẬT" : "TẮT")}`);
        }
      }));
    }

    // In-place update (không xoá nút DOM khi đang click chuột)
    const stEl = box.querySelector("#di-st");
    if (stEl) { stEl.textContent = st; stEl.className = on ? "st-on" : "st-off"; }
    if (d.fault) {
      const fltOn = isFault(selected), fEl = box.querySelector("#di-flt");
      if (fEl) {
        fEl.textContent = fltOn ? "⚠ ĐANG BÁO SỰ CỐ (1)" : "✓ Bình thường (0)";
        fEl.style.color = fltOn ? "var(--red)" : "var(--green)";
      }
    }
    const sinceRow = box.querySelector("#di-since-row");
    if (sinceRow) {
      if (onSince[selected]) {
        sinceRow.classList.remove("hidden");
        box.querySelector("#di-since").textContent = fmtDur(Date.now() - onSince[selected]);
      } else sinceRow.classList.add("hidden");
    }
    const rt = lastRuntime?.[selected];
    if (!isFloat && rt) {
      const rtEl = box.querySelector("#di-rt"), stCnt = box.querySelector("#di-starts");
      if (rtEl) rtEl.textContent = `${(rt.today_sec / 3600).toFixed(2)}h / ${(rt.total_sec / 3600).toFixed(2)}h`;
      if (stCnt) stCnt.textContent = rt.starts;
    }
    if (!isFloat && d.ctrl) {
      const cmdEl = box.querySelector("#di-cmd");
      if (cmdEl) {
        cmdEl.textContent = `${ctrlVal ? "BẬT (1)" : "TẮT (0)"}${tmrRem ? ` · còn ${tmrRem}s` : ""}`;
        cmdEl.style.color = ctrlVal ? "var(--cyan)" : "var(--muted)";
      }
      box.querySelector("#di-btn-on")?.classList.toggle("on-active", !!ctrlVal);
      box.querySelectorAll("[data-cmd]").forEach((b) => (b.disabled = !canCtl));
      const lk = box.querySelector("#di-lock");
      if (lk) { lk.textContent = lockMsg; lk.classList.toggle("hidden", canCtl); }
    }
  }

  window.Scada = { build, update, refreshInfo: () => selected && renderInfo(false) };
})();
