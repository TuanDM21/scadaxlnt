// Sơ đồ công nghệ Trạm XLNT T1 – SVG P&ID động + Bento KPIs + Ma trận Thiết bị (Read-Only SCADA)
(() => {
  const NS = "http://www.w3.org/2000/svg";
  let devs = {};            // id -> {name, addr, fault}
  let onSince = {};
  let prevOn = {};
  let selected = null;
  let lastState = null;
  let lastRuntime = {};
  let lastAlarms = [];
  let renderedId = null;

  const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (m) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[m]));

  const KPI_ICONS = {
    motors: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="3"/><path d="M12 3v3M12 18v3M3 12h3M18 12h3"/></svg>`,
    shield: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z"/><path d="m9 12 2 2 4-4"/></svg>`,
    alert: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0Z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>`,
    wind: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9.59 4.59A2 2 0 1 1 11 8H2m10.59 11.41A2 2 0 1 0 14 16H2m15.73-8.27A2.5 2.5 0 1 1 19.5 12H2"/></svg>`,
    wave: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 6c.6.5 1.2 1 2.5 1C7 7 7 5 9.5 5c2.6 0 2.4 2 5 2 2.5 0 2.5-2 5-2 1.3 0 1.9.5 2.5 1"/><path d="M2 12c.6.5 1.2 1 2.5 1 2.5 0 2.5-2 5-2 2.6 0 2.4 2 5 2 2.5 0 2.5-2 5-2 1.3 0 1.9.5 2.5 1"/><path d="M2 18c.6.5 1.2 1 2.5 1 2.5 0 2.5-2 5-2 2.6 0 2.4 2 5 2 2.5 0 2.5-2 5-2 1.3 0 1.9.5 2.5 1"/></svg>`,
    layers: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/></svg>`,
  };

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
    if (faulted && d.fault) return `LỖI ${d.fault}`;
    return d.fault ? `${d.addr} · ${d.fault}` : (d.addr || "");
  };

  const devLabel = (id, x, y, anchor = "middle") =>
    `<text x="${x}" y="${y}" text-anchor="${anchor}" class="dev-name">${esc(devs[id]?.name || id)}</text>
     <text x="${x}" y="${y + 14}" text-anchor="${anchor}" class="dev-addr" id="addr-${id}">${esc(devTagText(id))}</text>`;

  const led = (x, y) => `<circle cx="${x}" cy="${y}" r="5.5" class="led"/>`;

  const impeller = (cx, cy, r) =>
    `<g class="spin" style="transform-origin:${cx}px ${cy}px">
      <circle cx="${cx}" cy="${cy}" r="${r}" class="imp-ring"/>
      ${[0, 120, 240].map((a) => `<path d="M${cx},${cy} L${cx + r * 0.88},${cy - r * 0.24}" transform="rotate(${a} ${cx} ${cy})" class="imp-blade"/>`).join("")}
    </g>`;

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

  function svg() {
    return `<svg viewBox="0 0 1640 810" xmlns="${NS}" id="scadaSvg">
    <defs>
      <filter id="glow" x="-50%" y="-50%" width="200%" height="200%">
        <feGaussianBlur stdDeviation="3.5" result="b"/>
        <feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge>
      </filter>
    </defs>

    <!-- 0. Bảng tên kỹ thuật P&ID ACV (vùng thoáng phía trên trung tâm sơ đồ) -->
    <g class="svg-titleblock" transform="translate(930 16)">
      <rect x="0" y="0" width="268" height="60" rx="11" fill="#f8fafc" stroke="#38bdf8" stroke-opacity="0.5" stroke-width="1.5"/>
      <image href="/static/acv-logo.png" x="14" y="9" width="104" height="28" preserveAspectRatio="xMidYMid meet"/>
      <line x1="128" y1="10" x2="128" y2="50" stroke="#cbd5e1" stroke-width="1.2"/>
      <text x="138" y="26" fill="#0f172a" font-size="11.5" font-weight="700">TRẠM XLNT T1</text>
      <text x="138" y="43" fill="#475569" font-size="9.5" font-family="Fira Code, monospace" font-weight="600">LOGO! 8 · P&amp;ID</text>
      <text x="14" y="49" fill="#334155" font-size="8.8" font-weight="600">CẢNG HÀNG KHÔNG VIỆT NAM</text>
    </g>

    <!-- 1. Khung nhà Trạm XLNT T1 + Biển hiệu ACV trên mái nhà trạm -->
    <path d="M1036,320 L1320,172 L1604,320" class="house"/>
    <path d="M1062,350 V684 H1576 V350" class="house"/>
    <g class="house-brand" transform="translate(1248 242)">
      <rect x="0" y="0" width="144" height="44" rx="9" fill="#f8fafc" stroke="#22c55e" stroke-opacity="0.6" stroke-width="2"/>
      <image href="/static/acv-logo.png" x="12" y="6" width="120" height="32" preserveAspectRatio="xMidYMid meet"/>
    </g>
    <text x="1320" y="714" class="tank-label big house-label">ACV · Trạm XLNT T1</text>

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

    <!-- 3. Đường ống nước -->
    ${pipe("M124,666 V634 H163 M202,666 V634 H163 M163,634 V44 H462 V126", "water", ["pump_hg1", "pump_hg2"])}
    ${pipe("M436,204 V24 H296 V356 H456 V448", "water", ["pump_dh"])}
    ${pipe("M718,506 V360 H850 V528", "water", ["pump_hk"])}
    ${pipe("M864,572 V24 H695 V132", "water", ["pump_bun"])}
    ${pipe("M962,508 V480 H1080 V606 H1089 M1080,536 H1214 V606 H1224", "water", ["pump_hm1", "pump_hm2"])}
    ${pipe("M1110,584 V556 H1198 M1245,584 V556 H1198 M1198,556 V744 H1594 V754", "water", ["pump_hm1", "pump_hm2"])}
    ${pipe("M1475,606 H1461", "water", ["pump_rm"])}
    ${pipe("M1440,584 V500 H984 V508", "water", ["pump_rm"])}
    ${pipe("M1527,494 H1594 V744", "water dose", ["pump_dl"])}

    <!-- 4. Đường ống khí -->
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

    <!-- 7. Xả ra môi trường & chú thích đường ống -->
    <g class="env">
      <path d="M1594,756 c8,10 10,16 10,20 a10,10 0 0 1 -20,0 c0,-4 2,-10 10,-20z"/>
    </g>
    <text x="1594" y="798" class="tank-label env-label">Môi Trường</text>

    <g class="legend-svg" transform="translate(1380 20)">
      <line x1="0" x2="34" y1="8" y2="8" class="lg-air"/><text x="44" y="12">Ống cấp khí sục</text>
      <line x1="0" x2="34" y1="28" y2="28" class="lg-water"/><text x="44" y="32">Ống dẫn nước / bùn</text>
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

  function buildEquipMatrix() {
    const wrap = document.getElementById("equipStrip");
    if (!wrap) return;
    wrap.innerHTML = Object.entries(devs).map(([id, d]) => {
      const tag = d.fault ? `${d.addr} · ${d.fault}` : d.addr;
      return `<button type="button" class="eq-tile" data-eq="${id}" id="eq-${id}">
        <span class="eq-dot"></span>
        <div class="eq-meta">
          <div class="eq-name">${esc(d.name)}</div>
          <div class="eq-sub"><span class="mono">${esc(tag)}</span><span id="eq-st-${id}">–</span></div>
        </div>
      </button>`;
    }).join("");
    wrap.querySelectorAll("[data-eq]").forEach((btn) => {
      btn.onclick = () => select(selected === btn.dataset.eq ? null : btn.dataset.eq);
    });
  }

  function updateEquipMatrix() {
    for (const [id, d] of Object.entries(devs)) {
      const tile = document.getElementById(`eq-${id}`);
      if (!tile) continue;
      const on = isOn(id), flt = isFault(id), isFloat = id.startsWith("float");
      tile.classList.toggle("on", on && !flt);
      tile.classList.toggle("fault", flt);
      tile.classList.toggle("sel", selected === id);
      const stEl = document.getElementById(`eq-st-${id}`);
      if (stEl) {
        if (flt) stEl.textContent = `Lỗi ${d.fault}`;
        else if (isFloat) stEl.textContent = on ? "Mức cao" : "Mức thấp";
        else stEl.textContent = on ? "Đang chạy" : "Dừng";
      }
    }
  }

  // ------------------------------------------------------------ public API
  function build(cfg) {
    devs = cfg.process?.devices || {};
    document.getElementById("scadaStage").innerHTML = svg();
    document.querySelectorAll("#scadaSvg [data-dev]").forEach((g) =>
      g.addEventListener("click", (e) => { e.stopPropagation(); select(g.dataset.dev); }));
    document.getElementById("scadaSvg").addEventListener("click", () => select(null));
    buildEquipMatrix();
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
    updateEquipMatrix();
    if (selected) renderInfo();
  }

  function renderKpis() {
    const pumps = Object.keys(devs).filter((k) => k.startsWith("pump_") || k.startsWith("blower"));
    const run = pumps.filter(isOn).length;
    const faulted = pumps.filter(isFault);
    const fltKpi = faulted.length
      ? [`${faulted.length} lỗi: ${faulted.map((k) => devs[k].fault).join(", ")}`, "crit", KPI_ICONS.alert]
      : ["An toàn (0 sự cố)", "ok", KPI_ICONS.shield];
    const blowers = ["blower1", "blower2"].filter(isOn).map((k) => devs[k].name).join(", ") || "Đang dừng";
    const mbr = isOn("float_mbr_h")
      ? ["Mức cao (I17=1)", "warn"]
      : isOn("float_mbr_l")
      ? [isOn("pump_hm1") || isOn("pump_hm2") ? "Đủ nước · Đang hút xả" : "Đủ nước (I16=1)", "ok"]
      : ["Mức thấp / Cạn (I16=0)", "warn"];
    const hg = isOn("float_hg") ? ["Có nước (I13=1)", "ok"] : ["Mức thấp (I13=0)", ""];

    const k = [
      ["Động cơ vận hành", `${run} / ${pumps.length} thiết bị`, run ? "ok" : "", KPI_ICONS.motors],
      ["Bảo vệ quá tải (I1–I12)", fltKpi[0], fltKpi[1], fltKpi[2]],
      ["Cụm máy thổi khí", blowers, /Đang dừng/.test(blowers) ? "warn" : "ok", KPI_ICONS.wind],
      ["Phao Hố Gom (I13)", hg[0], hg[1], KPI_ICONS.wave],
      ["Bể Màng MBR (I16/I17)", mbr[0], mbr[1], KPI_ICONS.layers],
    ];
    document.getElementById("kpis").innerHTML = k.map(([t, v, c, ico]) =>
      `<div class="kpi ${c}">
        <div class="kpi-ico">${ico}</div>
        <div class="kpi-body"><span>${t}</span><b class="${/\d/.test(v) ? "mono" : ""}">${esc(v)}</b></div>
      </div>`).join("");
  }

  function select(id) {
    selected = id;
    document.querySelectorAll("#scadaSvg .dev").forEach((g) => g.classList.toggle("sel", g.dataset.dev === id));
    document.querySelectorAll("#equipStrip .eq-tile").forEach((t) => t.classList.toggle("sel", t.dataset.eq === id));
    renderInfo(true);
  }

  function renderInfo(rebuild = false) {
    const box = document.getElementById("devInfo");
    if (!selected || !devs[selected]) {
      renderedId = null;
      box.classList.add("hidden");
      return;
    }
    const d = devs[selected], on = isOn(selected), flt = isFault(selected), isFloat = selected.startsWith("float");
    const st = isFloat ? (on ? "TÁC ĐỘNG (Mức cao)" : "Không tác động") : (on ? "ĐANG CHẠY" : "DỪNG");

    if (rebuild || renderedId !== selected) {
      renderedId = selected;
      box.innerHTML = `<div class="ih">
          <div class="ih-brand">
            <span class="acv-plaque xs"><img src="/static/acv-logo.png" alt="ACV" class="acv-logo" /></span>
            <b>${esc(d.name)}</b>
          </div>
          <button type="button" class="x" id="infoClose" aria-label="Đóng thông tin thiết bị">
            <svg class="ico-xs" viewBox="0 0 24 24" aria-hidden="true"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
          </button>
        </div>
        <div class="row"><span>Địa chỉ kênh PLC</span><b class="mono">${esc(d.addr)}${d.fault ? ` · Lỗi ${esc(d.fault)}` : ""}</b></div>
        <div class="row"><span>Trạng thái hiện tại</span><b id="di-st">–</b></div>
        ${d.fault ? `<div class="row"><span>Rơ-le quá tải (${esc(d.fault)})</span><b id="di-flt">–</b></div>` : ""}
        <div class="row hidden" id="di-since-row"><span>Thời gian phiên chạy</span><b class="mono" id="di-since">–</b></div>
        ${!isFloat ? `
          <div class="row"><span>Giờ chạy H.nay / Tổng</span><b class="mono" id="di-rt">–</b></div>
          <div class="row"><span>Số lần khởi động</span><b class="mono" id="di-starts">–</b></div>
          <div class="row"><span>Chu kỳ bảo trì</span><b class="mono" id="di-maint">–</b></div>
        ` : ""}`;
      box.classList.remove("hidden");
      box.querySelector("#infoClose").onclick = () => select(null);
    }

    const stEl = box.querySelector("#di-st");
    if (stEl) {
      stEl.textContent = flt ? "SỰ CỐ QUÁ TẢI" : st;
      stEl.className = flt ? "st-flt" : (on ? "st-on" : "st-off");
    }
    if (d.fault) {
      const fEl = box.querySelector("#di-flt");
      if (fEl) {
        fEl.textContent = flt ? "ĐANG BÁO LỖI (1)" : "Bình thường (0)";
        fEl.className = flt ? "st-flt mono" : "st-on mono";
      }
    }
    const sinceRow = box.querySelector("#di-since-row");
    if (sinceRow) {
      if (onSince[selected]) {
        sinceRow.classList.remove("hidden");
        box.querySelector("#di-since").textContent = fmtDur(Date.now() - onSince[selected]);
      } else {
        sinceRow.classList.add("hidden");
      }
    }
    const rt = lastRuntime?.[selected];
    if (!isFloat && rt) {
      const rtEl = box.querySelector("#di-rt");
      const stCnt = box.querySelector("#di-starts");
      const mtEl = box.querySelector("#di-maint");
      if (rtEl) rtEl.textContent = `${(rt.today_sec / 3600).toFixed(2)}h / ${(rt.total_sec / 3600).toFixed(2)}h`;
      if (stCnt) stCnt.textContent = `${rt.starts} lần`;
      if (mtEl) {
        const mHr = (rt.maint_sec || 0) / 3600;
        const lim = rt.maint_limit_hr || 500;
        mtEl.textContent = `${mHr.toFixed(1)} / ${lim}h (${Math.min(100, Math.round((mHr / lim) * 100))}%)`;
      }
    }
  }

  window.Scada = { build, update };
})();
