/**
 * LeastCut Explorer — vanilla JS, no dependencies.
 *
 * XSS-safe rule: all dynamic strings (node IDs, names, patch text, edge
 * labels) are set via .textContent or setAttribute. innerHTML is only used
 * to clear a container ( = "").
 */
"use strict";

// ── State ──────────────────────────────────────────────────────────────
const SVG_NS  = "http://www.w3.org/2000/svg";
let mode      = "before";
let layer     = "all";
let cache     = { before: null, after: null };
let nodeMap   = {};          // id → datum
let selectedId = null;

// ── DOM refs ───────────────────────────────────────────────────────────
const graphSvg       = document.getElementById("graph");
const graphScroll    = document.getElementById("graph-scroll");
const statusEl       = document.getElementById("status");
const statStrip      = document.getElementById("stat-strip");
const inspectorBody  = document.getElementById("inspector-body");
const inspectorHead  = document.getElementById("inspector-heading");
const inspectorClose = document.getElementById("inspector-close");
const patchDrawer    = document.getElementById("patch-drawer");
const btnPatches     = document.getElementById("btn-patches");
const legendEl       = document.getElementById("legend");

// ── SVG helpers ─────────────────────────────────────────────────────────
function svgEl(tag, attrs) {
  const n = document.createElementNS(SVG_NS, tag);
  if (attrs) for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
  return n;
}

// ── Fetch ────────────────────────────────────────────────────────────────
async function fetchJSON(url) {
  const r = await fetch(url);
  if (!r.ok) throw new Error(`${r.status} from ${url}`);
  return r.json();
}

async function getMode(m) {
  if (!cache[m]) cache[m] = await fetchJSON(`/api/graph?mode=${m}`);
  return cache[m];
}

// ── Layout: 4-column force-free placement ────────────────────────────────
const COL_ORDER = ["Workflow", "Principal", "Policy", "Rule"];

function layout(nodes) {
  const W = graphScroll.clientWidth || 900;
  const PAD_X = 52;
  const PAD_Y = 48;
  const ROW_STEP = 44;
  const SUBCOLUMN_STEP = 104;
  const colGroups = {};
  for (const lbl of COL_ORDER) colGroups[lbl] = [];
  for (const n of nodes) {
    const group = colGroups[n.label];
    if (group) group.push(n);
  }

  const colCount = COL_ORDER.length;
  const laneWidth = (W - PAD_X * 2) / colCount;
  const subcolumns = Math.max(1, Math.floor((laneWidth - 14) / SUBCOLUMN_STEP));
  let maxRows = 0;
  for (const lbl of COL_ORDER) {
    maxRows = Math.max(maxRows, Math.ceil(colGroups[lbl].length / subcolumns));
  }
  const H = Math.max(500, PAD_Y * 2 + maxRows * ROW_STEP);
  graphSvg.style.width = `${W}px`;
  graphSvg.style.height = `${H}px`;
  graphSvg.setAttribute("width", String(W));
  graphSvg.setAttribute("height", String(H));

  COL_ORDER.forEach((lbl, ci) => {
    const list = colGroups[lbl] || [];
    const rows = Math.ceil(list.length / subcolumns);
    const laneStart = PAD_X + ci * laneWidth;
    list.forEach((n, i) => {
      const subcolumn = Math.floor(i / rows);
      const row = i % rows;
      const usedColumns = Math.min(subcolumns, Math.ceil(list.length / rows));
      const offset = (subcolumn - (usedColumns - 1) / 2) * SUBCOLUMN_STEP;
      n.x = laneStart + laneWidth / 2 + offset;
      n.y = PAD_Y + row * ROW_STEP;
    });
  });
}

// ── Visibility filter ────────────────────────────────────────────────────
function keepSet(data) {
  if (layer === "all") return null;
  const keep = new Set();
  const edgeTypeMap = {
    cloud:  new Set(["CAN_ESCALATE", "CUT_REMOVED"]),
    oidc:   new Set(["OIDC_TRUSTS", "CUT_REMOVED"]),
    ghaw:   new Set(["OIDC_TRUSTS", "CUT_REMOVED"]),
    finops: new Set(["OBSERVED_USAGE"]),
  };
  const targetType = edgeTypeMap[layer];
  for (const e of data.edges) {
    if (targetType.has(e.edge_type)) {
      keep.add(e.source);
      keep.add(e.target);
    }
  }
  if (layer === "finops") {
    for (const n of data.nodes) {
      if (n.finops_flagged) keep.add(n.id);
    }
  }
  return keep;
}

// ── Node shape drawing ───────────────────────────────────────────────────
const SHAPE_R = 13; // radius for circle, half-size for rect/diamond

const MARKER_MAP = {
  CAN_ESCALATE:   "url(#arrow-crimson)",
  ASSUMES:        "url(#arrow-slate)",
  OIDC_TRUSTS:    "url(#arrow-amber)",
  CUT_REMOVED:    "url(#arrow-cut)",
  OBSERVED_USAGE: "url(#arrow-green)",
};

function makeNodeShape(n) {
  const lbl = n.label;
  if (lbl === "Principal") {
    return svgEl("circle", {
      cx: n.x, cy: n.y, r: SHAPE_R,
      class: `node-shape${n.finops_flagged ? " finops-shape" : ""}`,
    });
  }
  if (lbl === "Policy") {
    const s = SHAPE_R * 1.4;
    return svgEl("rect", {
      x: n.x - s / 2, y: n.y - s / 2, width: s, height: s,
      rx: 2, class: "node-shape",
    });
  }
  if (lbl === "Rule") {
    const s = SHAPE_R * 1.5;
    const pts = [
      `${n.x},${n.y - s}`,
      `${n.x + s},${n.y}`,
      `${n.x},${n.y + s}`,
      `${n.x - s},${n.y}`,
    ].join(" ");
    return svgEl("polygon", { points: pts, class: "node-shape" });
  }
  if (lbl === "Workflow") {
    const s = SHAPE_R * 1.3;
    const pts = [
      `${n.x + s * 0.5},${n.y - s}`,
      `${n.x - s * 0.5},${n.y - s}`,
      `${n.x - s},${n.y}`,
      `${n.x - s * 0.5},${n.y + s}`,
      `${n.x + s * 0.5},${n.y + s}`,
      `${n.x + s},${n.y}`,
    ].join(" ");
    return svgEl("polygon", { points: pts, class: "node-shape" });
  }
  // fallback: circle
  return svgEl("circle", { cx: n.x, cy: n.y, r: SHAPE_R, class: "node-shape" });
}

// ── Render graph ─────────────────────────────────────────────────────────
function renderGraph(data) {
  // Clear everything except <defs>
  Array.from(graphSvg.children).forEach((c) => {
    if (!["title", "desc", "defs"].includes(c.localName)) c.remove();
  });
  nodeMap = {};

  if (data.summary.principals === 0 && data.summary.workflows === 0) {
    const width = graphScroll.clientWidth || 900;
    const height = graphScroll.clientHeight || 500;
    graphSvg.style.width = `${width}px`;
    graphSvg.style.height = `${height}px`;
    graphSvg.setAttribute("width", String(width));
    graphSvg.setAttribute("height", String(height));
    const x = width / 2;
    const y = height / 2;
    const title = svgEl("text", {
      x, y: y - 7, "text-anchor": "middle", class: "empty-title",
    });
    title.textContent = "No source data loaded";
    const help = svgEl("text", {
      x, y: y + 17, "text-anchor": "middle", class: "empty-help",
    });
    help.textContent = "Start leastcut serve with --tf-dir or --ghaw-dir";
    graphSvg.append(title, help);
    return;
  }

  layout(data.nodes);
  for (const n of data.nodes) nodeMap[n.id] = n;

  const keep = keepSet(data);
  if (keep && keep.size === 0) {
    const width = graphScroll.clientWidth || 900;
    const height = graphScroll.clientHeight || 500;
    graphSvg.style.width = `${width}px`;
    graphSvg.style.height = `${height}px`;
    graphSvg.setAttribute("width", String(width));
    graphSvg.setAttribute("height", String(height));
    const message = svgEl("text", {
      x: width / 2,
      y: height / 2,
      "text-anchor": "middle",
      class: "empty-title",
    });
    message.textContent = "No nodes in this layer";
    graphSvg.appendChild(message);
    return;
  }
  const visibleNodes = data.nodes.filter((n) => !keep || keep.has(n.id));
  const tabStopId = visibleNodes.some((n) => n.id === selectedId)
    ? selectedId
    : visibleNodes[0]?.id;
  const keyboardNodes = [];

  // Edges first (behind nodes)
  for (const e of data.edges) {
    const s = nodeMap[e.source];
    const t = nodeMap[e.target];
    if (!s || !t) continue;
    const dimmed = keep && !(keep.has(e.source) && keep.has(e.target));

    // Build a slightly curved path so overlapping edges are distinguishable
    const mx = (s.x + t.x) / 2 + (t.y - s.y) * 0.08;
    const my = (s.y + t.y) / 2 - (t.x - s.x) * 0.08;
    const path = svgEl("path", {
      d: `M${s.x},${s.y} Q${mx},${my} ${t.x},${t.y}`,
      class: `edge-path edge-${e.edge_type}${dimmed ? " dim" : ""}`,
      "marker-end": MARKER_MAP[e.edge_type] || "",
    });
    path.dataset.et     = e.edge_type;
    path.dataset.source = e.source;
    path.dataset.target = e.target;
    graphSvg.appendChild(path);
  }

  // Nodes
  for (const n of data.nodes) {
    const dimmed = keep && !keep.has(n.id);
    const g = svgEl("g", {
      class: `node node-${n.label}${dimmed ? " dim" : ""}${n.id === selectedId ? " selected" : ""}`,
      tabindex: !dimmed && n.id === tabStopId ? "0" : "-1",
      role: "button",
      "aria-label": `${n.label}: ${n.id}`,
      "aria-pressed": n.id === selectedId ? "true" : "false",
    });

    g.appendChild(makeNodeShape(n));

    // Short label below the shape
    const labelChars = graphScroll.clientWidth < 500 ? 5 : graphScroll.clientWidth < 900 ? 8 : 14;
    const shortId = n.id.length > labelChars
      ? n.id.slice(0, labelChars) + "…"
      : n.id;
    const lbl = svgEl("text", { x: n.x, y: n.y + SHAPE_R + 13, class: "node-label" });
    lbl.textContent = shortId;
    g.appendChild(lbl);

    g.dataset.nodeId = n.id;

    const activate = () => openInspector(n, data);
    g.addEventListener("click", activate);
    g.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); activate(); }
      const current = keyboardNodes.indexOf(g);
      let nextIndex = current;
      if (ev.key === "ArrowRight" || ev.key === "ArrowDown") nextIndex += 1;
      else if (ev.key === "ArrowLeft" || ev.key === "ArrowUp") nextIndex -= 1;
      else if (ev.key === "Home") nextIndex = 0;
      else if (ev.key === "End") nextIndex = keyboardNodes.length - 1;
      else return;
      ev.preventDefault();
      const next = keyboardNodes[(nextIndex + keyboardNodes.length) % keyboardNodes.length];
      if (next) {
        g.setAttribute("tabindex", "-1");
        next.setAttribute("tabindex", "0");
        next.focus();
      }
    });

    graphSvg.appendChild(g);
    if (!dimmed) keyboardNodes.push(g);
  }
}

// ── Stat strip ────────────────────────────────────────────────────────────
function renderStats(data) {
  statStrip.innerHTML = "";
  const s = data.summary;
  const hasSources = s.principals > 0 || s.workflows > 0;
  const rows = [
    ["Pre-cut paths",  s.pre_cut_paths,  s.pre_cut_paths  ? "danger" : "safe"],
    ["Post-cut paths", s.post_cut_paths, s.post_cut_paths ? "danger" : "safe"],
    ["Broken usages",  s.broken_usages,  s.broken_usages  ? "danger" : "safe"],
    ["FinOps findings",s.finops_findings,s.finops_findings ? "warn"   : ""],
    ["Cut actions",    s.cut_actions,    ""],
    ["Verified",       hasSources ? (data.verification.verified ? "yes" : "NO") : "n/a",
                       hasSources ? (data.verification.verified ? "safe" : "danger") : ""],
  ];
  for (const [lbl, val, cls] of rows) {
    const cell = document.createElement("div");
    cell.className = "stat";
    const l = document.createElement("div");
    l.className = "stat-label";
    l.textContent = lbl;
    const v = document.createElement("div");
    v.className = `stat-value${cls ? " " + cls : ""}`;
    v.textContent = String(val);
    cell.appendChild(l);
    cell.appendChild(v);
    statStrip.appendChild(cell);
  }
}

// ── Inspector ─────────────────────────────────────────────────────────────
function openInspector(n, data) {
  selectedId = n.id;
  // Highlight selected node
  document.querySelectorAll(".node").forEach((g) => {
    g.classList.remove("selected");
    g.setAttribute("aria-pressed", "false");
  });
  const gEl = graphSvg.querySelector(`[data-node-id="${CSS.escape(n.id)}"]`);
  if (gEl) {
    gEl.classList.add("selected");
    gEl.setAttribute("aria-pressed", "true");
  }

  inspectorHead.textContent = "Inspector";
  inspectorClose.hidden = false;
  inspectorBody.innerHTML = "";

  const title = document.createElement("p");
  title.className = "node-title";
  title.textContent = n.id;
  inspectorBody.appendChild(title);

  const badge = document.createElement("span");
  badge.className = `node-badge badge-${n.label}`;
  badge.textContent = n.label;
  inspectorBody.appendChild(badge);

  const fields = [
    ["name",          n.name         || "—"],
    ["kind",          n.kind         || "—"],
    ["category",      n.category     || "—"],
    ["toolsets",      (n.toolsets || []).join(", ") || "—"],
    ["network",       (n.network_allowed || []).join(", ") || "—"],
    ["id-token",      n.id_token_write ? "write" : "—"],
    ["finops flagged",n.finops_flagged  ? "yes"   : "—"],
  ];

  const dl = document.createElement("dl");
  dl.className = "kv-list";
  for (const [k, v] of fields) {
    if (v === "—" && k !== "name") continue; // skip empty rows except name
    const dt = document.createElement("dt");
    dt.textContent = k;
    const dd = document.createElement("dd");
    dd.textContent = String(v);
    dl.appendChild(dt);
    dl.appendChild(dd);
  }
  inspectorBody.appendChild(dl);

  // Connected edges
  const connectedEdges = data.edges.filter(
    (e) => e.source === n.id || e.target === n.id
  );
  if (connectedEdges.length > 0) {
    const eh = document.createElement("p");
    eh.className = "edges-heading";
    eh.textContent = "Edges";
    inspectorBody.appendChild(eh);
    for (const e of connectedEdges) {
      const row = document.createElement("div");
      row.className = "edge-row";

      const badge2 = document.createElement("span");
      badge2.className = `edge-type-label edge-type-${e.edge_type}`;
      badge2.textContent = e.edge_type.replace(/_/g, " ").toLowerCase();

      const src = document.createElement("span");
      src.textContent = e.source;
      const arr = document.createElement("span");
      arr.textContent = " → ";
      const tgt = document.createElement("span");
      tgt.textContent = e.target;

      row.appendChild(src);
      row.appendChild(arr);
      row.appendChild(badge2);
      row.appendChild(arr.cloneNode(true));
      row.appendChild(tgt);
      inspectorBody.appendChild(row);
    }
  }
}

inspectorClose.addEventListener("click", () => {
  const previousId = selectedId;
  selectedId = null;
  document.querySelectorAll(".node.selected").forEach((g) => {
    g.classList.remove("selected");
    g.setAttribute("aria-pressed", "false");
  });
  inspectorClose.hidden = true;
  inspectorHead.textContent = "Inspector";
  inspectorBody.innerHTML = "";
  const empty = document.createElement("div");
  empty.className = "inspector-empty";
  const ico = document.createElementNS(SVG_NS, "svg");
  ico.setAttribute("width", "32");
  ico.setAttribute("height", "32");
  ico.setAttribute("viewBox", "0 0 24 24");
  ico.setAttribute("fill", "none");
  ico.setAttribute("aria-hidden", "true");
  const circ = svgEl("circle", { cx: "12", cy: "12", r: "9", stroke: "currentColor", "stroke-width": "1.5" });
  const hand = svgEl("path", { d: "M12 7v5l3 3", stroke: "currentColor", "stroke-width": "1.5", "stroke-linecap": "round" });
  ico.appendChild(circ);
  ico.appendChild(hand);
  const msg = document.createElement("span");
  msg.textContent = "Select a node to inspect it";
  empty.appendChild(ico);
  empty.appendChild(msg);
  inspectorBody.appendChild(empty);
  if (previousId) {
    const previousNode = graphSvg.querySelector(
      `[data-node-id="${CSS.escape(previousId)}"]`
    );
    previousNode?.focus();
  }
});

// ── Legend ────────────────────────────────────────────────────────────────
function buildLegend() {
  legendEl.innerHTML = "";

  const nodeTypes = [
    { shape: "circle",  fill: "var(--paper)", stroke: "var(--ink)", label: "Principal" },
    { shape: "square",  fill: "var(--canvas)", stroke: "var(--slate)", label: "Policy" },
    { shape: "diamond", fill: "var(--crimson-tint)", stroke: "var(--crimson)", label: "Rule" },
    { shape: "hex",     fill: "var(--amber-tint)", stroke: "var(--amber)", label: "Workflow" },
  ];

  for (const { shape, fill, stroke, label } of nodeTypes) {
    const item = document.createElement("div");
    item.className = "legend-item";
    item.setAttribute("role", "listitem");
    const sw = document.createElement("div");
    sw.className = `swatch-${shape === "circle" ? "circle" : shape === "square" ? "square" : shape === "diamond" ? "diamond" : "hex"}`;
    sw.style.background = fill;
    sw.style.border = `1.5px solid ${stroke}`;
    const t = document.createElement("span");
    t.textContent = label;
    item.appendChild(sw);
    item.appendChild(t);
    legendEl.appendChild(item);
  }

  const edgeTypes = [
    { stroke: "var(--crimson)",   dash: "none", label: "attack path" },
    { stroke: "var(--slate)",     dash: "5 3",  label: "assumes role" },
    { stroke: "var(--amber)",     dash: "2 3",  label: "OIDC trust" },
    { stroke: "var(--crimson)",   dash: "6 3",  label: "severed" },
    { stroke: "var(--verdigris)", dash: "1 4",  label: "observed usage" },
  ];

  const sep = document.createElement("div");
  sep.style.cssText = "width:1px;height:16px;background:var(--rule);margin:0 4px;";
  legendEl.appendChild(sep);

  for (const { stroke, dash, label } of edgeTypes) {
    const item = document.createElement("div");
    item.className = "legend-item";
    item.setAttribute("role", "listitem");
    const sw = document.createElement("div");
    sw.className = "swatch";
    sw.style.background = stroke;
    if (dash !== "none") sw.style.backgroundImage = `repeating-linear-gradient(90deg, transparent, transparent 3px, var(--canvas) 3px, var(--canvas) 5px)`;
    const t = document.createElement("span");
    t.textContent = label;
    item.appendChild(sw);
    item.appendChild(t);
    legendEl.appendChild(item);
  }
}

buildLegend();

// ── Patch drawer ──────────────────────────────────────────────────────────
let patchesLoaded = false;

btnPatches.addEventListener("click", async () => {
  const isOpen = !patchDrawer.hidden;
  patchDrawer.hidden = isOpen;
  btnPatches.setAttribute("aria-expanded", String(!isOpen));
  btnPatches.classList.toggle("open", !isOpen);
  if (!isOpen && !patchesLoaded) {
    await loadPatches();
  }
});

async function loadPatches() {
  try {
    const data = await fetchJSON("/api/patches");
    const list = document.getElementById("tab-patches");
    list.textContent = "";
    if (data.patches.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      empty.textContent = "No file patches generated.";
      list.appendChild(empty);
    } else {
      for (const p of data.patches) {
        const details = document.createElement("details");
        details.className = "patch-file";
        const summary = document.createElement("summary");
        summary.textContent = p.name;
        details.appendChild(summary);
        const pre = document.createElement("pre");
        pre.textContent = p.text; // safe
        details.appendChild(pre);
        list.appendChild(details);
      }
    }
    const pr = document.getElementById("tab-pr");
    pr.textContent = data.pr_markdown; // safe
    patchesLoaded = true;
  } catch (err) {
    setStatus(`Failed to load patches: ${err.message}`, true);
  }
}

document.querySelectorAll(".patch-tab").forEach((tab) => {
  const selectTab = () => {
    document.querySelectorAll(".patch-tab").forEach((t) => {
      t.classList.remove("active");
      t.setAttribute("aria-selected", "false");
      t.setAttribute("tabindex", "-1");
    });
    tab.classList.add("active");
    tab.setAttribute("aria-selected", "true");
    tab.setAttribute("tabindex", "0");
    document.getElementById("tab-patches").hidden = tab.dataset.tab !== "patches";
    document.getElementById("tab-pr").hidden = tab.dataset.tab !== "pr";
  };
  tab.addEventListener("click", selectTab);
  tab.addEventListener("keydown", (ev) => {
    if (ev.key !== "ArrowLeft" && ev.key !== "ArrowRight") return;
    ev.preventDefault();
    const tabs = [...document.querySelectorAll(".patch-tab")];
    const delta = ev.key === "ArrowRight" ? 1 : -1;
    const next = tabs[(tabs.indexOf(tab) + delta + tabs.length) % tabs.length];
    next.click();
    next.focus();
  });
});

// ── Mode toggle ────────────────────────────────────────────────────────────
document.querySelectorAll("#mode-toggle button").forEach((btn) => {
  btn.addEventListener("click", async () => {
    document.querySelectorAll("#mode-toggle button").forEach((b) => {
      b.classList.remove("active");
      b.setAttribute("aria-pressed", "false");
    });
    btn.classList.add("active");
    btn.setAttribute("aria-pressed", "true");
    mode = btn.dataset.mode;
    await refresh();
  });
});

// ── Layer filter ───────────────────────────────────────────────────────────
document.querySelectorAll(".layer-pill").forEach((btn) => {
  btn.addEventListener("click", async () => {
    document.querySelectorAll(".layer-pill").forEach((b) => {
      b.classList.remove("active");
      b.setAttribute("aria-pressed", "false");
    });
    btn.classList.add("active");
    btn.setAttribute("aria-pressed", "true");
    layer = btn.dataset.layer;
    // Re-render from cache without refetch
    const data = cache[mode];
    if (data) { renderStats(data); renderGraph(data); }
  });
});

// ── Mode transition ────────────────────────────────────────────────────────
function crossFade(fn) {
  if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
    fn(); return;
  }
  graphSvg.classList.add("fading");
  graphSvg.addEventListener("transitionend", function handler() {
    graphSvg.removeEventListener("transitionend", handler);
    fn();
    graphSvg.classList.remove("fading");
  }, { once: true });
}

// ── Status ─────────────────────────────────────────────────────────────────
function setStatus(msg, error = false) {
  statusEl.textContent = msg;
  statusEl.className = `status-text${error ? " error" : ""}`;
}

// ── Main refresh ───────────────────────────────────────────────────────────
async function refresh() {
  setStatus("Loading…");
  try {
    const data = await getMode(mode);
    crossFade(() => {
      renderStats(data);
      renderGraph(data);
    });
    const pre  = data.summary.pre_cut_paths;
    const post = data.summary.post_cut_paths;
    if (data.summary.principals === 0 && data.summary.workflows === 0) {
      setStatus("No source data. Pass --tf-dir or --ghaw-dir.");
    } else {
      setStatus(`${mode === "before" ? pre + " attack paths" : post === 0 ? "0 paths remaining" : post + " paths remaining"} · ${data.summary.cut_actions} actions`);
    }
  } catch (err) {
    setStatus(`Error: ${err.message}`, true);
    statStrip.innerHTML = "";
    // Show error state in graph
    Array.from(graphSvg.children).forEach((c) => {
      if (!["title", "desc", "defs"].includes(c.localName)) c.remove();
    });
    const width = graphScroll.clientWidth || 400;
    const height = graphScroll.clientHeight || 300;
    graphSvg.style.width = `${width}px`;
    graphSvg.style.height = `${height}px`;
    graphSvg.setAttribute("width", String(width));
    graphSvg.setAttribute("height", String(height));
    const errText = svgEl("text", {
      x: width / 2,
      y: height / 2,
      "text-anchor": "middle",
      fill: "var(--crimson)",
      "font-size": "13",
    });
    errText.textContent = `Could not load graph: ${err.message}`;
    graphSvg.appendChild(errText);
  }
}

refresh();

window.addEventListener("resize", () => {
  const data = cache[mode];
  if (data) renderGraph(data);
});
