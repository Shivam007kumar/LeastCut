/**
 * LeastCut Explorer — vanilla JS, no dependencies.
 *
 * XSS-safe rule: all dynamic strings (node IDs, names, patch text, edge
 * labels) are set via .textContent or setAttribute. innerHTML is only used
 * to clear a container ( = "").
 *
 * Fix 1: hide unconnected Rule nodes by default; #toggle-all-rules shows them.
 * Fix 2: 100vh workbench — patch drawer as overlay, header patches button.
 * Fix 3: 4-column pipeline with cubic Bézier edges, column headers, sublabels.
 * Fix 4: summary / story view in the right rail when no node is selected.
 * Fix 5: re-open inspector on mode toggle if a node was already selected.
 * Fix 6: overflow-wrap:break-word chip lists for toolsets/network arrays.
 */
"use strict";

// ── State ──────────────────────────────────────────────────────────────
const SVG_NS  = "http://www.w3.org/2000/svg";
let mode      = "before";
let layer     = "all";
let cache     = { before: null, after: null };
let nodeMap   = {};          // id → datum
let selectedId = null;
let zoomScale  = 1.0;        // Fix 2: zoom level

// Fix 1: show-all-rules toggle state
let showAllRules = false;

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
const ruleCountEl    = document.getElementById("rule-count");
const toggleAllRules = document.getElementById("toggle-all-rules");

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

// ── Fix 1: connected Rule filter ─────────────────────────────────────────
function connectedNodeIds(data) {
  const connected = new Set();
  for (const e of data.edges) {
    connected.add(e.source);
    connected.add(e.target);
  }
  return connected;
}

function filterNodes(data) {
  if (showAllRules) return data.nodes;
  const relevantRules = new Set(
    data.edges
      .filter((e) => e.edge_type === "CAN_ESCALATE" || e.edge_type === "CUT_REMOVED")
      .map((e) => e.target)
  );
  return data.nodes.filter((n) => n.label !== "Rule" || relevantRules.has(n.id));
}

// ── Layout: 4-column pipeline ─────────────────────────────────────────────
const COL_ORDER   = ["Workflow", "Principal", "Policy", "Rule"];
const COL_HEADERS = ["1. Workflows", "2. IAM Roles", "3. Policies", "4. Escalation Risks"];

function layout(nodes) {
  const W       = graphScroll.clientWidth  || 900;
  const PAD_X   = 52;
  const PAD_Y   = 48;
  const MIN_H   = Math.max(graphScroll.clientHeight || 480, 420);
  const ROW_STEP = 48;
  const SUBCOLUMN_STEP = 104;
  const colGroups = {};
  for (const lbl of COL_ORDER) colGroups[lbl] = [];
  for (const n of nodes) {
    const group = colGroups[n.label];
    if (group) group.push(n);
  }

  const colCount = COL_ORDER.length;
  const laneWidth = (W - PAD_X * 2) / colCount;
  const columnLayouts = {};
  let H = MIN_H;
  for (const lbl of COL_ORDER) {
    const list = colGroups[lbl] || [];
    const subcolumns = showAllRules && list.length > 8
      ? Math.max(1, Math.floor((laneWidth - 14) / SUBCOLUMN_STEP))
      : 1;
    const rows = Math.ceil(list.length / subcolumns);
    columnLayouts[lbl] = { subcolumns, rows };
    if (list.length > 8 && subcolumns === 1) {
      const top = lbl === "Rule" ? 95 : 80;
      const bottom = lbl === "Rule" ? 70 : 60;
      H = Math.max(H, top + bottom + Math.max(0, list.length - 1) * ROW_STEP);
    } else if (showAllRules && list.length > 8) {
      const top = lbl === "Rule" ? 95 : 80;
      const bottom = lbl === "Rule" ? 70 : 60;
      H = Math.max(H, top + bottom + Math.max(0, rows - 1) * ROW_STEP);
    }
  }

  const scaledW = Math.round(W * zoomScale);
  const scaledH = Math.round(H * zoomScale);
  graphSvg.style.width  = `${scaledW}px`;
  graphSvg.style.height = `${scaledH}px`;
  graphSvg.setAttribute("width",  String(scaledW));
  graphSvg.setAttribute("height", String(scaledH));
  graphSvg.setAttribute("viewBox", `0 0 ${W} ${H}`);

  COL_ORDER.forEach((lbl, ci) => {
    const list = colGroups[lbl] || [];
    const { subcolumns, rows } = columnLayouts[lbl];
    const laneStart = PAD_X + ci * laneWidth;
    const top = lbl === "Rule" ? 95 : 80;
    const bottom = lbl === "Rule" ? 70 : 60;
    list.forEach((n, i) => {
      const subcolumn = Math.floor(i / Math.max(rows, 1));
      const row = i % rows;
      const usedColumns = Math.min(subcolumns, Math.ceil(list.length / Math.max(rows, 1)));
      const offset = (subcolumn - (usedColumns - 1) / 2) * SUBCOLUMN_STEP;
      n.x = laneStart + laneWidth / 2 + offset;
      if (list.length === 1) {
        n.y = H / 2;
      } else if (subcolumns === 1) {
        const yTop = lbl === "Rule" ? 95 : 80;
        const yBottom = H - (lbl === "Rule" ? 70 : 60);
        n.y = yTop + (yBottom - yTop) * (i / (list.length - 1));
      } else {
        const yBottom = H - bottom;
        n.y = rows > 1 ? top + (yBottom - top) * (row / (rows - 1)) : H / 2;
      }
    });
  });

  return { W, H, laneWidth, PAD_X, PAD_Y };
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
const SHAPE_R = 13;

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
  return svgEl("circle", { cx: n.x, cy: n.y, r: SHAPE_R, class: "node-shape" });
}

// ── Fix 3: cubic Bézier edge path ────────────────────────────────────────
function nodeBoundaryRadius(n) {
  if (n.label === "Rule") return SHAPE_R * 1.5;
  if (n.label === "Workflow") return SHAPE_R * 1.3;
  if (n.label === "Policy") return SHAPE_R * 0.7;
  return SHAPE_R;
}

function bezierPath(s, t) {
  const sameLane = Math.abs(t.x - s.x) < 1;
  const direction = sameLane ? 1 : (t.x > s.x ? 1 : -1);
  const bend = sameLane ? Math.max(nodeBoundaryRadius(s), nodeBoundaryRadius(t)) + 24 : 0;
  const sx = s.x + direction * nodeBoundaryRadius(s);
  const tx = t.x + (sameLane ? direction : -direction) * nodeBoundaryRadius(t);
  const midX = sameLane
    ? s.x + direction * bend
    : (sx + tx) / 2;
  return `M${sx},${s.y} C${midX},${s.y} ${midX},${t.y} ${tx},${t.y}`;
}

// ── Render graph ─────────────────────────────────────────────────────────
function renderGraph(data) {
  Array.from(graphSvg.children).forEach((c) => {
    if (!["title", "desc", "defs"].includes(c.localName)) c.remove();
  });
  nodeMap = {};
  graphSvg.setAttribute("data-mode", mode);

  // Fix 1: update rule count badge
  const allRules = data.nodes.filter((n) => n.label === "Rule");
  if (ruleCountEl) ruleCountEl.textContent = String(allRules.length);

  if (data.summary.principals === 0 && data.summary.workflows === 0) {
    const width  = graphScroll.clientWidth  || 900;
    const height = graphScroll.clientHeight || 500;
    graphSvg.style.width  = `${width}px`;
    graphSvg.style.height = `${height}px`;
    graphSvg.setAttribute("width", String(width));
    graphSvg.setAttribute("height", String(height));
    graphSvg.setAttribute("viewBox", `0 0 ${width} ${height}`);
    const title = svgEl("text", { x: width / 2, y: height / 2 - 7, "text-anchor": "middle", class: "empty-title" });
    title.textContent = "No source data loaded";
    const help  = svgEl("text", { x: width / 2, y: height / 2 + 17, "text-anchor": "middle", class: "empty-help" });
    help.textContent = "Start leastcut serve with --tf-dir or --ghaw-dir";
    graphSvg.append(title, help);
    return;
  }

  // Fix 1: filter disconnected Rule nodes unless toggle is on
  const visNodes = filterNodes(data);

  layout(visNodes);
  for (const n of visNodes) nodeMap[n.id] = n;
  // Also map the full set for edges
  for (const n of data.nodes) if (!nodeMap[n.id]) nodeMap[n.id] = { ...n, x: -9999, y: -9999 };

  const keep = keepSet(data);
  const removedRuleIds = new Set(
    data.edges.filter((e) => e.edge_type === "CUT_REMOVED").map((e) => e.target)
  );
  const activeRuleIds = new Set(
    data.edges.filter((e) => e.edge_type === "CAN_ESCALATE").map((e) => e.target)
  );
  const resolvedRuleIds = new Set(
    [...removedRuleIds].filter((id) => !activeRuleIds.has(id))
  );
  const ownerTaggedIds = new Set(
    (data.cut_actions || [])
      .filter((a) => a.type === "add_owner_tag")
      .map((a) => a.target)
  );

  if (keep && keep.size === 0) {
    const width  = graphScroll.clientWidth  || 900;
    const height = graphScroll.clientHeight || 500;
    graphSvg.style.width  = `${width}px`;
    graphSvg.style.height = `${height}px`;
    graphSvg.setAttribute("width", String(width));
    graphSvg.setAttribute("height", String(height));
    graphSvg.setAttribute("viewBox", `0 0 ${width} ${height}`);
    const msg = svgEl("text", { x: width / 2, y: height / 2, "text-anchor": "middle", class: "empty-title" });
    msg.textContent = "No nodes in this layer";
    graphSvg.appendChild(msg);
    return;
  }

  // Fix 3: draw column header labels after layout (which sets width/height)
  const W = parseInt(graphSvg.getAttribute("viewBox")?.split(" ")[2] || graphSvg.getAttribute("width"), 10) || 900;
  const PAD_X    = 52;
  const laneWidth = (W - PAD_X * 2) / COL_ORDER.length;
  COL_HEADERS.forEach((hdr, ci) => {
    const cx = PAD_X + ci * laneWidth + laneWidth / 2;
    const colHdr = svgEl("text", { x: cx, y: 20, class: "col-header" });
    colHdr.textContent = hdr;
    graphSvg.appendChild(colHdr);
  });

  // Edges first (behind nodes) — Fix 3: cubic Bézier
  for (const e of data.edges) {
    const s = nodeMap[e.source];
    const t = nodeMap[e.target];
    if (!s || !t || s.x === -9999 || t.x === -9999) continue;
    const dimmed = keep && !(keep.has(e.source) && keep.has(e.target));
    const path = svgEl("path", {
      d: bezierPath(s, t),
      class: `edge-path edge-${e.edge_type}${dimmed ? " dim" : ""}`,
      "marker-end": MARKER_MAP[e.edge_type] || "",
    });
    path.dataset.et     = e.edge_type;
    path.dataset.source = e.source;
    path.dataset.target = e.target;
    graphSvg.appendChild(path);
  }

  // Nodes
  const keyboardNodes = [];
  const tabStopId = visNodes.some((n) => n.id === selectedId)
    ? selectedId
    : visNodes[0]?.id;

  for (const n of visNodes) {
    const dimmed = keep && !keep.has(n.id);
    const resolvedRule = mode === "after" && n.label === "Rule" && resolvedRuleIds.has(n.id);
    const ownerResolved = mode === "after" && n.label === "Principal" && ownerTaggedIds.has(n.id);
    const g = svgEl("g", {
      class: `node node-${n.label}${dimmed ? " dim" : ""}${n.id === selectedId ? " selected" : ""}${resolvedRule ? " resolved" : ""}${ownerResolved ? " finops-resolved" : ""}${n.finops_flagged ? " finops" : ""}`,
      tabindex: !dimmed && n.id === tabStopId ? "0" : "-1",
      role: "button",
      "aria-label": `${n.label}: ${n.id}`,
      "aria-pressed": n.id === selectedId ? "true" : "false",
    });

    g.appendChild(makeNodeShape(n));

    // Fix 3: short truncated label
    const labelChars = graphScroll.clientWidth < 500 ? 5 : graphScroll.clientWidth < 900 ? 8 : 14;
    const shortId = n.id.length > labelChars ? n.id.slice(0, labelChars) + "…" : n.id;
    const lbl = svgEl("text", { x: n.x, y: n.y + SHAPE_R + 13, class: "node-label" });
    lbl.textContent = shortId;
    g.appendChild(lbl);

    // Rule sub-label records the cut state explicitly after remediation.
    if (n.label === "Rule" && resolvedRule) {
      const subLbl = svgEl("text", { x: n.x, y: n.y + SHAPE_R + 23, class: "rule-sublabel" });
      subLbl.textContent = "severed ✓";
      g.appendChild(subLbl);
    } else if (n.label === "Rule" && (n.category || n.name)) {
      const sub = n.category || (n.name.length > 18 ? n.name.slice(0, 16) + "…" : n.name);
      const subLbl = svgEl("text", { x: n.x, y: n.y + SHAPE_R + 23, class: "rule-sublabel" });
      subLbl.textContent = sub;
      g.appendChild(subLbl);
    }

    // FinOps warning clears to an owner confirmation after the tag action.
    if (n.label === "Principal" && (n.finops_flagged || ownerResolved)) {
      const badgeR = ownerResolved ? 13 : 8;
      const bx = n.x + SHAPE_R - 2;
      const by = n.y - SHAPE_R + 2;
      const badgeCircle = svgEl("circle", {
        cx: bx, cy: by, r: badgeR,
        fill: ownerResolved ? "var(--verdigris)" : "var(--amber)",
        stroke: "var(--paper)", "stroke-width": "1.5",
      });
      g.appendChild(badgeCircle);
      const badgeText = svgEl("text", {
        x: bx, y: by + (ownerResolved ? 3 : 3),
        class: `finops-badge${ownerResolved ? " finops-badge-resolved" : ""}`,
      });
      badgeText.textContent = ownerResolved ? "✓" : "!";
      g.appendChild(badgeText);
      if (ownerResolved) {
        const ownerLabel = svgEl("text", {
          x: bx + badgeR + 3, y: by + 3, class: "finops-owner-label",
        });
        ownerLabel.textContent = "owner ✓";
        g.appendChild(ownerLabel);
      }
    }

    g.dataset.nodeId = n.id;
    const activate = () => { openInspector(n, data); };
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
    ["Verified",
      hasSources ? (data.verification.verified ? "yes" : "NO") : "n/a",
      hasSources ? (data.verification.verified ? "safe" : "danger") : ""],
  ];
  for (const [lbl, val, cls] of rows) {
    const cell = document.createElement("div");
    const activeBefore = mode === "before" && (lbl === "Pre-cut paths" || lbl === "FinOps findings");
    const activeAfter = mode === "after" && (lbl === "Post-cut paths" || lbl === "Verified");
    let activeTone = lbl === "FinOps findings" ? "active-warn" : "active-safe";
    if (lbl === "Pre-cut paths" && Number(val) > 0) activeTone = "active-danger";
    if (lbl === "Post-cut paths" && Number(val) > 0) activeTone = "active-danger";
    if (lbl === "Verified" && val === "NO") activeTone = "active-danger";
    cell.className = `stat${activeBefore || activeAfter ? ` ${activeTone}` : ""}`;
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

function appendCutDiffs(container, data) {
  if (mode !== "after") return;
  const actions = data.cut_actions || [];
  const trimActions = actions.filter((a) => a.type === "trim_toolset" || a.type === "trim_domain");
  const ownerActions = actions.filter((a) => a.type === "add_owner_tag");
  if (trimActions.length === 0 && ownerActions.length === 0) return;

  const section = document.createElement("section");
  section.className = "cut-diffs";
  const heading = document.createElement("p");
  heading.className = "summary-section-label";
  heading.textContent = "Before → After";
  section.appendChild(heading);

  const workflows = new Map(data.nodes.filter((n) => n.label === "Workflow").map((n) => [n.id, n]));
  const principals = new Map(data.nodes.filter((n) => n.label === "Principal").map((n) => [n.id, n]));
  const targets = [...new Set(trimActions.map((a) => a.target))];

  function addDiffRow(parent, label, beforeValues, removedValues) {
    const row = document.createElement("div");
    row.className = "cut-diff-row";
    const name = document.createElement("span");
    name.className = "cut-diff-label";
    name.textContent = label;
    row.appendChild(name);

    const chips = document.createElement("div");
    chips.className = "chip-list";
    const removedSet = new Set(removedValues.map(String));
    const values = [...new Set([
      ...beforeValues.map(String).filter((value) => !removedSet.has(value)),
      ...beforeValues.map(String).filter((value) => removedSet.has(value)),
      ...removedSet,
    ])];
    for (const value of values) {
      const chip = document.createElement("span");
      chip.className = removedSet.has(value) ? "chip chip-removed" : "chip";
      if (removedSet.has(value)) {
        const strike = document.createElement("del");
        strike.textContent = value;
        const state = document.createElement("span");
        state.className = "diff-state";
        state.textContent = "removed";
        chip.append(strike, state);
      } else {
        chip.textContent = value;
      }
      chips.appendChild(chip);
    }
    row.appendChild(chips);
    parent.appendChild(row);
  }

  for (const target of targets) {
    const workflow = workflows.get(target);
    const related = trimActions.filter((a) => a.target === target);
    const group = document.createElement("div");
    group.className = "cut-diff-group";
    const title = document.createElement("p");
    title.className = "cut-diff-target";
    title.textContent = workflow?.name || target;
    group.appendChild(title);

    const toolsetRemovals = related
      .filter((a) => a.type === "trim_toolset")
      .map((a) => a.details?.toolset)
      .filter(Boolean);
    if (toolsetRemovals.length) {
      addDiffRow(group, "toolsets", workflow?.toolsets || [], toolsetRemovals);
    }
    const domainRemovals = related
      .filter((a) => a.type === "trim_domain")
      .map((a) => a.details?.domain)
      .filter(Boolean);
    if (domainRemovals.length) {
      addDiffRow(group, "network", workflow?.network_allowed || [], domainRemovals);
    }
    section.appendChild(group);
  }

  for (const action of ownerActions) {
    const principal = principals.get(action.target);
    const row = document.createElement("div");
    row.className = "cut-diff-row owner-diff";
    const label = document.createElement("span");
    label.className = "cut-diff-label";
    label.textContent = principal?.name || action.target;
    row.appendChild(label);
    const before = document.createElement("span");
    before.className = "chip chip-removed";
    const oldOwner = document.createElement("del");
    oldOwner.textContent = principal?.tags?.owner || "missing";
    const removed = document.createElement("span");
    removed.className = "diff-state";
    removed.textContent = principal?.tags?.owner ? "replaced" : "before";
    before.append(oldOwner, removed);
    const after = document.createElement("span");
    after.className = "chip chip-added";
    after.textContent = `${action.details?.owner || "owner"} added`;
    row.append(before, after);
    section.appendChild(row);
  }

  container.appendChild(section);
}

// ── Fix 4: summary / story view ──────────────────────────────────────────
function renderSummaryView(data) {
  inspectorHead.textContent = "Inspector";
  inspectorClose.hidden = true;
  inspectorBody.innerHTML = "";

  if (!data || (data.summary.principals === 0 && data.summary.workflows === 0)) {
    const empty = document.createElement("div");
    empty.className = "inspector-empty";
    const msg = document.createElement("span");
    msg.textContent = "Select a node to inspect it";
    empty.appendChild(msg);
    inspectorBody.appendChild(empty);
    return;
  }

  const wrap = document.createElement("div");
  wrap.className = "summary-panel";

  // Status banner
  const banner = document.createElement("div");
  const isAfter = mode === "after";
  const pre  = data.summary.pre_cut_paths;
  const post = data.summary.post_cut_paths;
  const verified = data.verification.verified;
  const finops = data.summary.finops_findings;

  if (isAfter) {
    banner.className = `summary-banner ${post === 0 && verified ? "safe" : "danger"}`;
    const line1 = document.createElement("div");
    line1.textContent = post === 0
      ? `0 attack paths remaining · ${data.summary.broken_usages} broken usages`
      : `${post} attack paths still active`;
    const line2 = document.createElement("div");
    line2.style.marginTop = "2px";
    line2.style.fontWeight = "400";
    line2.textContent = verified ? "Verified — cut is sound" : "NOT verified";
    banner.appendChild(line1);
    banner.appendChild(line2);
  } else {
    banner.className = `summary-banner ${pre > 0 ? "danger" : "safe"}`;
    const line1 = document.createElement("div");
    line1.textContent = pre > 0
      ? `${pre} active attack path${pre === 1 ? "" : "s"} · ${finops} FinOps violation${finops === 1 ? "" : "s"}`
      : "No active attack paths";
    banner.appendChild(line1);
  }
  wrap.appendChild(banner);

  // Attack chains list
  const chains = data.attack_paths || [];
  if (chains.length > 0 && !isAfter) {
    const lbl = document.createElement("p");
    lbl.className = "summary-section-label";
    lbl.textContent = "Active attack chains";
    wrap.appendChild(lbl);

    const ul = document.createElement("ul");
    ul.className = "summary-chain";
    // Build a node map for names
    const nm = {};
    for (const n of data.nodes) nm[n.id] = n;

    for (const ap of chains) {
      const li = document.createElement("li");
      // Build chain: source → ... → target rule
      const chain = [...(ap.path_nodes || [ap.source]), ap.target];
      const chainStr = chain.join(" → ");
      const ruleNode = nm[ap.target];
      const ruleDesc = ruleNode ? (ruleNode.category || ruleNode.name || ap.target) : ap.target;
      li.textContent = `${chainStr}  (${ruleDesc})`;
      li.dataset.chainSource = ap.source;
      li.dataset.chainTarget = ap.target;
      li.addEventListener("click", () => {
        // Highlight the source node
        const srcNode = nm[ap.source];
        if (srcNode && nodeMap[ap.source]) {
          openInspector(srcNode, data);
        }
      });
      ul.appendChild(li);
    }
    wrap.appendChild(ul);
  }

  // After-cut: what changed
  if (isAfter) {
    const actions = data.cut_actions || [];
    const severed  = actions.filter((a) => a.type === "replace_policy" || a.type === "add_deny");
    const trimWf   = actions.filter((a) => a.type === "trim_toolset" || a.type === "trim_domain");
    const ownerTag = actions.filter((a) => a.type === "add_owner_tag");

    if (severed.length > 0) {
      const lbl = document.createElement("p");
      lbl.className = "summary-section-label";
      lbl.textContent = "Escalation permissions severed";
      wrap.appendChild(lbl);
      for (const a of severed.slice(0, 6)) {
        const row = document.createElement("div");
        row.className = "summary-finops";
        row.style.color = "var(--verdigris)";
        row.style.fontSize = "11px";
        row.style.marginBottom = "2px";
        row.textContent = `${a.target} — ${a.type.replace(/_/g, " ")}`;
        wrap.appendChild(row);
      }
    }

    if (trimWf.length > 0) {
      const lbl = document.createElement("p");
      lbl.className = "summary-section-label";
      lbl.textContent = "Workflow permissions trimmed";
      wrap.appendChild(lbl);
      for (const a of trimWf.slice(0, 6)) {
        const row = document.createElement("div");
        row.style.fontSize = "11px";
        row.style.marginBottom = "2px";
        row.style.color = "var(--muted)";
        const detail = a.details?.toolset || a.details?.domain || "";
        row.textContent = `${a.target} — removed ${detail}`;
        wrap.appendChild(row);
      }
    }

    if (ownerTag.length > 0) {
      const lbl = document.createElement("p");
      lbl.className = "summary-section-label";
      lbl.textContent = "FinOps owner tags added";
      wrap.appendChild(lbl);
      for (const a of ownerTag) {
        const row = document.createElement("div");
        row.className = "summary-finops";
        row.textContent = `${a.target} → ${a.details?.owner || ""}`;
        wrap.appendChild(row);
      }
    }
  }

  // FinOps violations in before view
  if (!isAfter && finops > 0) {
    const lbl = document.createElement("p");
    lbl.className = "summary-section-label";
    lbl.textContent = "FinOps violations";
    wrap.appendChild(lbl);
    for (const n of data.nodes) {
      if (!n.finops_flagged) continue;
      const row = document.createElement("div");
      row.className = "summary-finops";
      row.style.fontSize = "11px";
      row.style.marginBottom = "2px";
      row.textContent = `${n.id} — missing owner email tag`;
      wrap.appendChild(row);
    }
  }

  appendCutDiffs(wrap, data);

  // Hint at the bottom
  const hint = document.createElement("p");
  hint.className = "summary-hint";
  hint.textContent = "Select a node to inspect it";
  wrap.appendChild(hint);

  inspectorBody.appendChild(wrap);
}

// ── Inspector ─────────────────────────────────────────────────────────────
function openInspector(n, data) {
  selectedId = n.id;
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

  // Fix 5: "What this means" summary box
  const meaningBox = document.createElement("div");
  meaningBox.className = "meaning-box";
  let meaning = "";
  if (n.label === "Principal") {
    const edgeTypes = new Set(
      data.edges.filter((e) => e.source === n.id || e.target === n.id).map((e) => e.edge_type)
    );
    if (edgeTypes.has("CAN_ESCALATE")) {
      meaning = `${n.id} can escalate its own privileges — it has at least one active attack path in this view.`;
    } else if (edgeTypes.has("CUT_REMOVED")) {
      meaning = `${n.id} previously had escalation paths. The rollback cut removed them while preserving observed usage.`;
    } else if (edgeTypes.has("OBSERVED_USAGE")) {
      meaning = `${n.id} has no escalation paths. Only observed legitimate usage edges are present.`;
    } else {
      meaning = `${n.id} is a ${n.kind || "principal"} with no active edge connections in this view.`;
    }
    if (n.finops_flagged) {
      const ownerAction = (data.cut_actions || []).find(
        (a) => a.type === "add_owner_tag" && a.target === n.id
      );
      meaning += mode === "after" && ownerAction
        ? ` FinOps owner tag added: ${ownerAction.details?.owner || "owner recorded"}.`
        : " No valid owner email tag — FinOps action required.";
    }
  } else if (n.label === "Rule") {
    meaning = `${n.name || n.id} (${n.category || "escalation rule"}): any principal connected to this node can exploit the described privilege-escalation path.`;
  } else if (n.label === "Policy") {
    const holders = data.edges
      .filter((e) => e.edge_type === "OBSERVED_USAGE" && e.target === n.id)
      .map((e) => e.source);
    meaning = holders.length > 0
      ? `Grants observed usage for: ${holders.slice(0, 3).join(", ")}${holders.length > 3 ? "…" : ""}.`
      : `Policy document — attached to one or more principals.`;
  } else if (n.label === "Workflow") {
    if (n.id_token_write) {
      meaning = `${n.id} can mint an OIDC token (id-token: write). Any role that trusts this workflow's GitHub OIDC claims is reachable from here.`;
    } else {
      meaning = `${n.id} is a gh-aw workflow. It cannot assume AWS roles directly (no id-token: write).`;
    }
  }
  meaningBox.textContent = meaning;
  if (meaning) inspectorBody.appendChild(meaningBox);

  const title = document.createElement("p");
  title.className = "node-title";
  title.textContent = n.id;
  inspectorBody.appendChild(title);

  const badge = document.createElement("span");
  badge.className = `node-badge badge-${n.label}`;
  badge.textContent = n.label;
  inspectorBody.appendChild(badge);

  // Fix 6: render toolsets and network as chip lists
  const dl = document.createElement("dl");
  dl.className = "kv-list";

  const plainFields = [
    ["name",      n.name         || "—"],
    ["kind",      n.kind         || "—"],
    ["category",  n.category     || "—"],
    ["id-token",  n.id_token_write ? "write" : "—"],
  ];

  for (const [k, v] of plainFields) {
    if (v === "—" && k !== "name") continue;
    const dt = document.createElement("dt"); dt.textContent = k;
    const dd = document.createElement("dd"); dd.textContent = String(v);
    dl.appendChild(dt); dl.appendChild(dd);
  }

  // Chip lists for arrays
  const arrayFields = [
    ["toolsets", n.toolsets || []],
    ["network",  n.network_allowed || []],
  ];
  for (const [k, arr] of arrayFields) {
    if (!arr.length) continue;
    const dt = document.createElement("dt"); dt.textContent = k;
    const dd = document.createElement("dd");
    const chips = document.createElement("div");
    chips.className = "chip-list";
    for (const val of arr) {
      const chip = document.createElement("span");
      chip.className = "chip";
      chip.textContent = String(val);
      chips.appendChild(chip);
    }
    dd.appendChild(chips);
    dl.appendChild(dt); dl.appendChild(dd);
  }

  if (n.finops_flagged) {
    const dt = document.createElement("dt"); dt.textContent = "finops";
    const ownerAction = (data.cut_actions || []).find(
      (a) => a.type === "add_owner_tag" && a.target === n.id
    );
    const isResolved = mode === "after" && ownerAction;
    const dd = document.createElement("dd");
    dd.textContent = isResolved ? `owner ✓ ${ownerAction.details?.owner || "tag added"}` : "missing owner tag";
    dd.style.color = isResolved ? "var(--verdigris)" : "var(--amber)";
    dl.appendChild(dt); dl.appendChild(dd);
  }

  inspectorBody.appendChild(dl);

  appendCutDiffs(inspectorBody, data);

  // Connected edges
  const connectedEdges = data.edges.filter((e) => e.source === n.id || e.target === n.id);
  if (connectedEdges.length > 0) {
    const eh = document.createElement("p");
    eh.className = "edges-heading";
    eh.textContent = "Edges";
    inspectorBody.appendChild(eh);
    for (const e of connectedEdges) {
      const row = document.createElement("div");
      row.className = "edge-row";
      const src   = document.createElement("span"); src.textContent = e.source;
      const arr   = document.createElement("span"); arr.textContent = " → ";
      const badge2 = document.createElement("span");
      badge2.className = `edge-type-label edge-type-${e.edge_type}`;
      badge2.textContent = e.edge_type.replace(/_/g, " ").toLowerCase();
      const tgt   = document.createElement("span"); tgt.textContent = e.target;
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
  // Fix 4: show summary view on close
  const data = cache[mode];
  if (data) {
    renderSummaryView(data);
  } else {
    inspectorHead.textContent = "Inspector";
    inspectorBody.innerHTML = "";
    const empty = document.createElement("div");
    empty.className = "inspector-empty";
    const msg = document.createElement("span");
    msg.textContent = "Select a node to inspect it";
    empty.appendChild(msg);
    inspectorBody.appendChild(empty);
  }
  if (previousId) {
    graphSvg.querySelector(`[data-node-id="${CSS.escape(previousId)}"]`)?.focus();
  }
});

// ── Legend ────────────────────────────────────────────────────────────────
function buildLegend() {
  legendEl.innerHTML = "";
  const nodeTypes = [
    { shape: "circle",  fill: "var(--paper)",         stroke: "var(--ink)",      label: "Principal" },
    { shape: "square",  fill: "var(--canvas)",         stroke: "var(--slate)",    label: "Policy" },
    { shape: "diamond", fill: "var(--crimson-tint)",   stroke: "var(--crimson)",  label: "Rule" },
    { shape: "hex",     fill: "var(--amber-tint)",     stroke: "var(--amber)",    label: "Workflow" },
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
    item.appendChild(sw); item.appendChild(t);
    legendEl.appendChild(item);
  }
  const sep = document.createElement("div");
  sep.style.cssText = "width:1px;height:16px;background:var(--rule);margin:0 4px;";
  legendEl.appendChild(sep);
  const edgeTypes = [
    { stroke: "var(--crimson)",   dash: "none", label: "attack path" },
    { stroke: "var(--slate)",     dash: "5 3",  label: "assumes role" },
    { stroke: "var(--amber)",     dash: "2 3",  label: "OIDC trust" },
    { stroke: "var(--crimson)",   dash: "6 3",  label: "severed" },
    { stroke: "var(--verdigris)", dash: "1 4",  label: "observed usage" },
  ];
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
    item.appendChild(sw); item.appendChild(t);
    legendEl.appendChild(item);
  }
}
buildLegend();

// ── Fix 1: show-all-rules toggle ─────────────────────────────────────────
toggleAllRules.addEventListener("change", () => {
  showAllRules = toggleAllRules.checked;
  const data = cache[mode];
  if (data) renderGraph(data);
});

// ── Fix 2: zoom controls ─────────────────────────────────────────────────
document.getElementById("btn-zoom-in").addEventListener("click", () => {
  zoomScale = Math.min(2.5, zoomScale + 0.2);
  const data = cache[mode];
  if (data) renderGraph(data);
});
document.getElementById("btn-zoom-out").addEventListener("click", () => {
  zoomScale = Math.max(0.4, zoomScale - 0.2);
  const data = cache[mode];
  if (data) renderGraph(data);
});
document.getElementById("btn-fit").addEventListener("click", () => {
  zoomScale = 1.0;
  const data = cache[mode];
  if (data) renderGraph(data);
  graphScroll.scrollLeft = 0;
  graphScroll.scrollTop  = 0;
});

// ── Patch drawer ──────────────────────────────────────────────────────────
let patchesLoaded = false;

function togglePatchDrawer(open) {
  const isOpen = open !== undefined ? open : patchDrawer.hidden;
  patchDrawer.hidden = !isOpen;
  btnPatches.setAttribute("aria-expanded", String(isOpen));
  btnPatches.classList.toggle("open", isOpen);
  if (isOpen && !patchesLoaded) loadPatches();
  if (!isOpen) btnPatches.focus();
}

btnPatches.addEventListener("click", () => togglePatchDrawer());

document.getElementById("patch-drawer-close").addEventListener("click", () => togglePatchDrawer(false));
document.addEventListener("keydown", (ev) => {
  if (ev.key === "Escape" && !patchDrawer.hidden) togglePatchDrawer(false);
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
    document.getElementById("tab-pr").textContent = data.pr_markdown; // safe
    patchesLoaded = true;
  } catch (err) {
    setStatus(`Failed to load patches: ${err.message}`, true);
  }
}

// Fix 2: Copy button
document.getElementById("btn-copy").addEventListener("click", async () => {
  const patchesTab = document.getElementById("tab-patches");
  const prTab      = document.getElementById("tab-pr");
  const content    = prTab.hidden
    ? patchesTab.textContent
    : prTab.textContent;
  try {
    await navigator.clipboard.writeText(content);
    const btn = document.getElementById("btn-copy");
    btn.textContent = "Copied!";
    setTimeout(() => { btn.textContent = "Copy"; }, 1500);
  } catch (_) {
    setStatus("Clipboard access is unavailable in this browser.", true);
  }
});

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
    const tabs = [...document.querySelectorAll(".patch-tab[role=tab]")];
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
  btn.addEventListener("click", () => {
    document.querySelectorAll(".layer-pill").forEach((b) => {
      b.classList.remove("active");
      b.setAttribute("aria-pressed", "false");
    });
    btn.classList.add("active");
    btn.setAttribute("aria-pressed", "true");
    layer = btn.dataset.layer;
    const data = cache[mode];
    if (data) { renderStats(data); renderGraph(data); }
  });
});

// ── Mode transition ────────────────────────────────────────────────────────
function crossFade(fn) {
  if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) { fn(); return; }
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
      // Fix 5: re-open inspector when toggling mode if a node was selected
      if (selectedId && nodeMap[selectedId]) {
        openInspector(nodeMap[selectedId], data);
      } else {
        renderSummaryView(data);
      }
    });
    const pre  = data.summary.pre_cut_paths;
    const post = data.summary.post_cut_paths;
    if (data.summary.principals === 0 && data.summary.workflows === 0) {
      setStatus("No source data. Pass --tf-dir or --ghaw-dir.");
    } else {
      setStatus(mode === "before"
        ? `${pre} attack path${pre === 1 ? "" : "s"} · ${data.summary.cut_actions} actions`
        : post === 0 ? "0 paths remaining" : `${post} path${post === 1 ? "" : "s"} remaining`);
    }
  } catch (err) {
    setStatus(`Error: ${err.message}`, true);
    statStrip.innerHTML = "";
    Array.from(graphSvg.children).forEach((c) => {
      if (!["title", "desc", "defs"].includes(c.localName)) c.remove();
    });
    const width  = graphScroll.clientWidth  || 400;
    const height = graphScroll.clientHeight || 300;
    graphSvg.style.width  = `${width}px`;
    graphSvg.style.height = `${height}px`;
    graphSvg.setAttribute("width", String(width));
    graphSvg.setAttribute("height", String(height));
    graphSvg.setAttribute("viewBox", `0 0 ${width} ${height}`);
    const errText = svgEl("text", {
      x: width / 2, y: height / 2, "text-anchor": "middle",
      fill: "var(--crimson)", "font-size": "13",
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
