type Fixture = 'real-scan' | 'iam-vulnerable';
type Mode = 'before' | 'after';
type Layer = 'all' | 'cloud' | 'oidc' | 'workflow' | 'finops';
type NodeKind = 'workflow' | 'principal' | 'policy' | 'usage' | 'rule';
type EdgeKind = 'policy' | 'usage' | 'oidc' | 'assumes' | 'escalates';
type Tab = 'overview' | 'inspector' | 'patches' | 'markdown';

interface Node {
  key: string;
  id: string;
  name: string;
  kind: NodeKind;
  properties: Record<string, unknown>;
}
interface Edge {
  source: string;
  target: string;
  kind: EdgeKind;
  label: string;
}
interface Snapshot {
  nodes: Node[];
  edges: Edge[];
  attackPaths: { source: string; target: string; pathNodes: string[]; type: string }[];
  removedEdges?: Edge[];
}
interface CutAction {
  type: string;
  nodeKeys: string[];
  details: Record<string, unknown>;
}
interface ExportMetadata {
  schemaVersion: 1;
  revision: string;
  fixtureId: Fixture;
}
interface Graph extends ExportMetadata {
  summary: {
    beforePaths: number;
    afterPaths: number;
    cutActions: number;
    preservedCalls: number;
    preservedTools: number;
    preservedDomains: number;
    brokenUsages: number;
  };
  verification: { verified: boolean; basis: string };
  cutActions: CutAction[];
  before: Snapshot;
  after: Snapshot;
}
interface Review extends ExportMetadata {
  patches: { path: string; unifiedDiff: string }[];
  prMarkdown: string;
  terminal?: string;
}

const fixtureNames = { 'real-scan': 'Real Scan', 'iam-vulnerable': 'IAM-Vulnerable' };
let selectedFixture: Fixture = 'real-scan';
const fixtureListeners = new Set<(id: Fixture) => void>();

export function connectFixturePicker(select: HTMLSelectElement, onChange: (id: Fixture) => void) {
  select.value = selectedFixture;
  fixtureListeners.add(id => {
    select.value = id;
    onChange(id);
  });
  select.addEventListener('change', () => {
    const id = select.value;
    if ((id !== 'real-scan' && id !== 'iam-vulnerable') || selectedFixture === id) return;
    selectedFixture = id;
    for (const listener of fixtureListeners) listener(id);
  });
}

export function wireTabs(list: HTMLElement, onSelect?: (panelId: string) => void) {
  const tabs = [...list.querySelectorAll<HTMLButtonElement>('[role=tab]')];

  function select(tab: HTMLButtonElement) {
    for (const item of tabs) {
      const active = item === tab;
      item.setAttribute('aria-selected', String(active));
      item.tabIndex = active ? 0 : -1;
      const panel = document.getElementById(item.getAttribute('aria-controls')!);
      if (panel) panel.hidden = !active;
    }
    onSelect?.(tab.getAttribute('aria-controls')!);
  }

  tabs.forEach((tab, index) => {
    tab.addEventListener('click', () => select(tab));
    tab.addEventListener('keydown', event => {
      let next: number;
      switch (event.key) {
        case 'ArrowLeft': next = (index + tabs.length - 1) % tabs.length; break;
        case 'ArrowRight': next = (index + 1) % tabs.length; break;
        case 'Home': next = 0; break;
        case 'End': next = tabs.length - 1; break;
        default: return;
      }
      event.preventDefault();
      select(tabs[next]);
      tabs[next].focus();
    });
  });
  return (panelId: string) => {
    const tab = tabs.find(item => item.getAttribute('aria-controls') === panelId);
    if (tab) select(tab);
  };
}

const graphCache = new Map<Fixture, Promise<Graph>>();
const reviewCache = new Map<Fixture, Promise<Review>>();

function fetchOnce<T extends ExportMetadata>(
  cache: Map<Fixture, Promise<T>>,
  id: Fixture,
  file: 'graph' | 'review',
) {
  const cached = cache.get(id);
  if (cached) return cached;
  const request = fetch(`/demo/${id}/${file}.json`).then(async response => {
    if (!response.ok) throw new Error(`Fixture request failed (${response.status})`);
    const data = await response.json() as T;
    if (data.schemaVersion !== 1 || data.fixtureId !== id) throw new Error('Fixture metadata differs');
    return data;
  }).catch(error => {
    cache.delete(id);
    throw error;
  });
  cache.set(id, request);
  return request;
}

export function loadReview(id: Fixture) {
  return fetchOnce(reviewCache, id, 'review');
}

const svgNamespace = 'http://www.w3.org/2000/svg';
const lanes = ['Workflow', 'IAM role', 'Policy', 'Rule'] as const;
const nodeLane: Record<NodeKind, number> = { workflow: 0, principal: 1, policy: 2, usage: 2, rule: 3 };
const kindName = { workflow: 'Workflow', principal: 'IAM principal', policy: 'Policy', usage: 'Observed usage', rule: 'Rule' };
const graphWidth = 752;
const laneWidth = graphWidth / lanes.length;

function svg<K extends keyof SVGElementTagNameMap>(name: K, attributes: Record<string, string | number> = {}) {
  const element = document.createElementNS(svgNamespace, name);
  for (const [key, value] of Object.entries(attributes)) element.setAttribute(key, String(value));
  return element;
}

function element<K extends keyof HTMLElementTagNameMap>(name: K, content: string, className?: string) {
  const result = document.createElement(name);
  result.textContent = content;
  if (className) result.className = className;
  return result;
}

function list(items: string[]) {
  const result = document.createElement('ul');
  for (const value of items) result.append(element('li', value));
  return result;
}

function edgeEndpoints(edges: Edge[]) {
  return new Set(edges.flatMap(edge => [edge.source, edge.target]));
}

function orderedView(graph: Graph, mode: Mode, layer: Layer, showUnconnected: boolean) {
  const snapshot = graph[mode];
  const edges = [
    ...(snapshot.removedEdges ?? []).map(edge => ({ ...edge, removed: true })),
    ...snapshot.edges.map(edge => ({ ...edge, removed: false })),
  ];
  const resolved = new Set(graph.cutActions.filter(action => action.type === 'add_owner_tag').flatMap(action => action.nodeKeys));
  const owners = new Set(snapshot.nodes.filter(node =>
    node.properties.ownerFinding || mode === 'after' && resolved.has(node.key)
  ).map(node => node.key));
  let matchingEdges = edges;
  let visible: Set<string> | undefined;

  switch (layer) {
    case 'cloud':
      matchingEdges = edges.filter(edge => edge.kind === 'policy' || edge.kind === 'assumes' || edge.kind === 'escalates');
      visible = edgeEndpoints(matchingEdges);
      for (const node of snapshot.nodes) if (node.kind === 'principal') visible.add(node.key);
      break;
    case 'oidc':
      matchingEdges = edges.filter(edge => edge.kind === 'oidc');
      visible = edgeEndpoints(matchingEdges);
      break;
    case 'workflow': {
      const workflows = new Set(snapshot.nodes.filter(node => node.kind === 'workflow').map(node => node.key));
      matchingEdges = edges.filter(edge => workflows.has(edge.source) || workflows.has(edge.target));
      visible = new Set([...workflows, ...edgeEndpoints(matchingEdges)]);
      break;
    }
    case 'finops':
      matchingEdges = edges.filter(edge => edge.kind === 'usage' && owners.has(edge.source));
      visible = new Set([...owners, ...edgeEndpoints(matchingEdges)]);
      break;
  }

  const connected = edgeEndpoints(matchingEdges);
  const allConnected = edgeEndpoints([...graph.before.edges, ...graph.after.edges]);
  const nodes = snapshot.nodes
    .filter(node => (!visible || visible.has(node.key)) &&
      (node.kind !== 'rule' || connected.has(node.key) || showUnconnected && layer === 'all'))
    .sort((a, b) => nodeLane[a.kind] - nodeLane[b.kind] ||
      Number(connected.has(b.key)) - Number(connected.has(a.key)) ||
      (a.kind === 'usage' ? 1 : 0) - (b.kind === 'usage' ? 1 : 0) ||
      (a.key < b.key ? -1 : Number(a.key > b.key)));

  return { nodes, edges: matchingEdges, owners, resolved, allConnected };
}

interface Point { x: number; y: number; node: Node }

function edgeCurve(source: Point, target: Point) {
  const sameLane = source.x === target.x;
  const direction = target.x < source.x ? -1 : 1;
  const sx = source.x + direction * (source.node.kind === 'usage' ? 6 : 13);
  const tx = target.x + (sameLane ? direction : -direction) * (target.node.kind === 'usage' ? 6 : 15);
  const bend = sameLane ? sx + 44 : (sx + tx) / 2;
  return `M${sx} ${source.y} C${bend} ${source.y} ${bend} ${target.y} ${tx} ${target.y}`;
}

function shape(kind: NodeKind, x: number, y: number) {
  const attributes = { class: 'node-shape' };
  switch (kind) {
    case 'workflow':
      return svg('polygon', { ...attributes, points: `${x-8},${y-12} ${x+8},${y-12} ${x+15},${y} ${x+8},${y+12} ${x-8},${y+12} ${x-15},${y}` });
    case 'rule':
      return svg('polygon', { ...attributes, points: `${x},${y-15} ${x+15},${y} ${x},${y+15} ${x-15},${y}` });
    case 'policy':
      return svg('rect', { ...attributes, x: x-10, y: y-10, width: 20, height: 20, rx: 1 });
    default:
      return svg('circle', { ...attributes, cx: x, cy: y, r: kind === 'usage' ? 5 : 12 });
  }
}

function graphText(x: number, y: number, content: string, className: string) {
  const text = svg('text', { x, y, class: className });
  text.textContent = content;
  return text;
}

const propertyNames: Record<string, string> = {
  category: 'Category', services: 'Services', source: 'Source', identityType: 'Identity type',
  tags: 'Tags', arn: 'ARN', ownerFinding: 'Missing owner email', permissions: 'Permissions',
  idTokenWrite: 'id-token: write', toolsets: 'Toolsets', network: 'Network', bash: 'Bash',
  policyId: 'Policy ID', statementCount: 'Statements', awsManaged: 'AWS managed',
  contentUnknown: 'Content unknown', observation: 'Observation', resource: 'Resource',
};

function formatProperty(value: unknown) {
  if (typeof value === 'boolean') return value ? 'Yes' : 'No';
  if (Array.isArray(value)) return value.join(', ');
  if (value && typeof value === 'object') {
    return Object.entries(value).map(([key, entry]) => `${key} = ${String(entry)}`).join('\n');
  }
  return String(value ?? '');
}

export function initializeExplorer(root: HTMLElement) {
  const select = root.querySelector<HTMLSelectElement>('select[data-fixture-select]')!;
  const modeButtons = [...root.querySelectorAll<HTMLButtonElement>('[data-mode]')];
  const layerButtons = [...root.querySelectorAll<HTMLButtonElement>('[data-layer]')];
  const graphScroll = root.querySelector<HTMLElement>('.graph-scroll')!;
  const graphSvg = root.querySelector<SVGSVGElement>('.explorer-svg')!;
  const drawing = root.querySelector<SVGGElement>('[data-graph-drawing]')!;
  const graphMessage = root.querySelector<HTMLElement>('[data-graph-message]')!;
  const graphStatus = root.querySelector<HTMLElement>('[data-graph-status]')!;
  const graphRetry = root.querySelector<HTMLButtonElement>('[data-graph-retry]')!;
  const showAll = root.querySelector<HTMLButtonElement>('[data-show-all]')!;
  const ruleToggle = root.querySelector<HTMLInputElement>('[data-show-rules]')!;
  const ruleLabel = ruleToggle.closest('label')!;
  const overview = root.querySelector<HTMLElement>('#explorer-overview')!;
  const inspector = root.querySelector<HTMLElement>('#explorer-inspector')!;
  const patchContent = root.querySelector<HTMLElement>('[data-patch-content]')!;
  const patchFile = root.querySelector<HTMLSelectElement>('[data-patch-file]')!;
  const patchDiff = patchContent.querySelector('pre')!;
  const markdown = root.querySelector<HTMLElement>('[data-markdown-content]')!;
  const reviewLoading = root.querySelector<HTMLElement>('[data-review-loading]')!;
  const reviewError = root.querySelector<HTMLElement>('[data-review-error]')!;
  const tabList = root.querySelector<HTMLElement>('.rail-tabs')!;

  let fixture = selectedFixture;
  let mode: Mode = 'before';
  let layer: Layer = 'all';
  let tab: Tab = 'overview';
  let selected: string | undefined;
  let focused: string | undefined;
  let generation = 0;
  let active = false;
  let graph: Graph | undefined;
  let review: Review | undefined;
  let graphButtons = new Map<string, SVGGElement>();

  function pressed(buttons: HTMLButtonElement[], key: 'mode' | 'layer', value: string) {
    for (const button of buttons) button.setAttribute('aria-pressed', String(button.dataset[key] === value));
  }

  function showGraphMessage(message: string, retry = false, empty = false) {
    graphMessage.textContent = message;
    graphMessage.hidden = message === '';
    graphRetry.hidden = !retry;
    showAll.hidden = !empty;
    graphSvg.toggleAttribute('hidden', message !== '');
  }

  function updateDetails() {
    if (!graph) {
      overview.replaceChildren(element('p', 'Fixture totals will appear here.'));
      inspector.replaceChildren(element('p', 'Select a node to inspect it.'));
      return;
    }
    const { summary, verification } = graph;
    overview.replaceChildren(
      element('h3', fixtureNames[fixture]),
      element('p', `${summary.beforePaths} → ${summary.afterPaths}`, 'overview-total'),
      element('p', 'Modeled paths across the full fixture', 'muted'),
      list([
        `${summary.cutActions} cut actions`,
        `${summary.preservedCalls} ${fixture === 'iam-vulnerable' ? 'synthetic ' : ''}calls preserved`,
        ...(summary.preservedTools ? [`${summary.preservedTools} recorded tool preserved`] : []),
        ...(summary.preservedDomains ? [`${summary.preservedDomains} recorded domain preserved`] : []),
        `${summary.brokenUsages} broken usages`,
      ]),
      element('p', verification.verified ? `Verified with ${verification.basis}.` : 'Verification failed.', 'verification-basis'),
    );
    const snapshot = graph[mode];
    const node = snapshot.nodes.find(item => item.key === selected);
    if (!node) {
      inspector.replaceChildren(element('p', 'Select a node to inspect it.'));
      return;
    }

    const index = new Map(snapshot.nodes.map(item => [item.key, item]));
    const related = [...snapshot.edges, ...(snapshot.removedEdges ?? [])].filter(edge =>
      edge.source === node.key || edge.target === node.key
    );
    const properties = document.createElement('dl');
    for (const [key, value] of Object.entries(node.properties)) {
      const display = formatProperty(value);
      if (!display) continue;
      properties.append(element('dt', propertyNames[key] ?? key), element('dd', display));
    }

    inspector.replaceChildren(
      element('span', kindName[node.kind], 'muted'),
      element('h3', node.kind === 'usage' ? node.name : node.id, 'inspector-id'),
      ...(node.name !== node.id && node.kind !== 'usage' ? [element('p', node.name)] : []),
      properties,
    );
    if (related.length) {
      const removed = new Set(snapshot.removedEdges ?? []);
      inspector.append(element('h4', 'Links'), list(related.map(edge => {
        const other = edge.source === node.key ? edge.target : edge.source;
        const display = index.get(other)?.name ?? other;
        return `${edge.source === node.key ? '→' : '←'} ${display} · ${edge.label}${removed.has(edge) ? ' (severed)' : ''}`;
      })));
    }

    const actionKeys = new Set([node.key]);
    if (node.kind === 'rule') {
      for (const edge of related) if (edge.kind === 'escalates') actionKeys.add(edge.source);
    } else if (node.kind === 'policy' || node.kind === 'usage') {
      for (const edge of related) if (edge.target === node.key) actionKeys.add(edge.source);
    }
    const actions = graph.cutActions.filter(action => action.nodeKeys.some(key => actionKeys.has(key)));
    if (actions.length) {
      const actionList = document.createElement('ul');
      for (const action of actions) {
        const item = element('li', action.type.replaceAll('_', ' '));
        const details = Object.entries(action.details)
          .map(([key, value]) => `${key.replaceAll('_', ' ')} · ${formatProperty(value)}`);
        if (details.length) item.append(list(details));
        actionList.append(item);
      }
      inspector.append(element('h4', mode === 'after' ? 'Applied cut actions' : 'Proposed cut actions'), actionList);
    }
  }

  function moveFocus(key: string, focus = true) {
    if (focused) graphButtons.get(focused)?.setAttribute('tabindex', '-1');
    focused = key;
    const button = graphButtons.get(key);
    button?.setAttribute('tabindex', '0');
    if (focus) button?.focus();
  }

  function inspect(key: string) {
    if (selected) graphButtons.get(selected)?.setAttribute('aria-pressed', 'false');
    selected = key;
    graphButtons.get(key)?.setAttribute('aria-pressed', 'true');
    moveFocus(key, false);
    updateDetails();
    selectTab('explorer-inspector');
  }

  function renderGraph() {
    if (!graph) return;
    const { nodes, edges, owners, resolved, allConnected } = orderedView(graph, mode, layer, ruleToggle.checked);
    const { summary } = graph;
    const count = mode === 'after' ? summary.afterPaths : summary.beforePaths;
    graphStatus.textContent = `${count} modeled paths ${mode === 'after' ? 'after' : 'before'} cut · ${summary.preservedCalls} preserved calls`;
    ruleLabel.hidden = layer !== 'all' || !graph[mode].nodes.some(node => node.kind === 'rule' && !allConnected.has(node.key));
    drawing.replaceChildren();
    graphButtons = new Map();
    if (!nodes.length) {
      showGraphMessage('No matching nodes.', false, true);
      updateDetails();
      return;
    }
    showGraphMessage('');

    const rows = [0, 0, 0, 0];
    const positions = new Map<string, Point>();
    for (const node of nodes) {
      const lane = nodeLane[node.kind];
      positions.set(node.key, { node, x: (lane + 0.5) * laneWidth, y: 74 + rows[lane]++ * 60 });
    }
    const height = Math.max(302, 74 + Math.max(...rows) * 60);
    graphSvg.setAttribute('viewBox', `0 0 ${graphWidth} ${height}`);
    graphSvg.setAttribute('width', String(graphWidth));
    graphSvg.setAttribute('height', String(height));
    lanes.forEach((name, index) => {
      const x = (index + 0.5) * laneWidth;
      drawing.append(svg('path', { d: `M${x} 46V${height - 14}`, class: 'graph-guide' }));
      drawing.append(graphText(x, 29, name, 'graph-lane'));
    });

    for (const edge of edges) {
      const source = positions.get(edge.source);
      const target = positions.get(edge.target);
      if (!source || !target) continue;
      const kind = edge.removed ? 'removed' : edge.kind;
      const line = svg('path', { d: edgeCurve(source, target), class: `graph-edge edge-${kind}`,
        'marker-end': `url(#graph-arrow-${kind})` });
      const title = svg('title');
      title.textContent = `${source.node.name} → ${target.node.name} · ${edge.label}${edge.removed ? ' (severed)' : ''}`;
      line.append(title);
      drawing.append(line);
    }

    const keys = [...positions.keys()];
    focused = focused && positions.has(focused) ? focused : selected && positions.has(selected) ? selected : keys[0];
    keys.forEach((key, index) => {
      const { x, y, node } = positions.get(key)!;
      const titleId = `graph-node-label-${index}`;
      const ownerClass = owners.has(key) ? resolved.has(key) && mode === 'after' ? ' owner-fixed' : ' owner-missing' : '';
      const group = svg('g', { class: `graph-node graph-${node.kind}${ownerClass}`, role: 'button',
        tabindex: key === focused ? 0 : -1, 'aria-labelledby': titleId, 'aria-pressed': String(key === selected) });
      const title = svg('title', { id: titleId });
      const label = node.kind === 'usage' ? node.name : node.id;
      title.textContent = `${kindName[node.kind]} ${label}`;
      const short = label.length > 23 ? `${label.slice(0, 22)}…` : label;
      group.append(
        title,
        svg('rect', { x: x - 78, y: y - 20, width: 156, height: 50, rx: 3, class: 'node-focus' }),
        shape(node.kind, x, y),
        graphText(x, y + 27, short, 'graph-node-label'),
      );
      if (ownerClass) group.append(graphText(x + 22, y - 2, ownerClass === ' owner-fixed' ? '✓' : '!', 'owner-mark'));
      group.addEventListener('click', () => inspect(key));
      group.addEventListener('focus', () => moveFocus(key, false));
      group.addEventListener('keydown', event => {
        if (event.key === 'Enter' || event.key === ' ') {
          event.preventDefault();
          inspect(key);
          return;
        }
        let next: number;
        switch (event.key) {
          case 'ArrowLeft':
          case 'ArrowUp': next = (index + keys.length - 1) % keys.length; break;
          case 'ArrowRight':
          case 'ArrowDown': next = (index + 1) % keys.length; break;
          case 'Home': next = 0; break;
          case 'End': next = keys.length - 1; break;
          default: return;
        }
        event.preventDefault();
        moveFocus(keys[next]);
      });
      graphButtons.set(key, group);
      drawing.append(group);
    });
    updateDetails();
  }

  async function refreshGraph() {
    const requestGeneration = generation;
    showGraphMessage('Loading fixture…');
    graphStatus.textContent = '';
    try {
      const data = await fetchOnce(graphCache, fixture, 'graph');
      if (generation !== requestGeneration) return;
      graph = data;
      renderGraph();
    } catch {
      if (generation === requestGeneration) showGraphMessage('Couldn’t load this fixture.', true);
    }
  }

  function displayPatch() {
    patchDiff.textContent = review?.patches[patchFile.selectedIndex]?.unifiedDiff ?? '';
    patchDiff.scrollTo(0, 0);
  }

  function presentReview() {
    const isReport = tab === 'patches' || tab === 'markdown';
    if (!isReport) return;
    patchContent.hidden = !review;
    markdown.hidden = !review;
  }

  async function refreshReview() {
    if (review) {
      presentReview();
      return;
    }
    const requestGeneration = generation;
    reviewLoading.hidden = false;
    reviewError.hidden = true;
    try {
      const data = await loadReview(fixture);
      if (generation !== requestGeneration) return;
      if (graph && graph.revision !== data.revision) throw new Error('Review revision differs from the graph');
      if (!review) {
        review = data;
        patchFile.replaceChildren(...data.patches.map(patch => element('option', patch.path)));
        markdown.textContent = data.prMarkdown;
        displayPatch();
      }
      presentReview();
    } catch {
      if (generation === requestGeneration) reviewError.hidden = tab !== 'patches' && tab !== 'markdown';
    } finally {
      if (generation === requestGeneration) reviewLoading.hidden = true;
    }
  }

  const selectTab = wireTabs(tabList, id => {
    tab = id.slice('explorer-'.length) as Tab;
    reviewError.hidden = true;
    if (tab === 'patches' || tab === 'markdown') void refreshReview();
    else reviewLoading.hidden = true;
  });

  connectFixturePicker(select, id => {
    generation += 1;
    fixture = id;
    graph = review = undefined;
    selected = focused = undefined;
    mode = 'before';
    layer = 'all';
    ruleToggle.checked = false;
    ruleLabel.hidden = true;
    patchContent.hidden = markdown.hidden = true;
    patchFile.replaceChildren();
    patchDiff.textContent = markdown.textContent = '';
    graphStatus.textContent = '';
    graphScroll.scrollTo(0, 0);
    pressed(modeButtons, 'mode', mode);
    pressed(layerButtons, 'layer', layer);
    selectTab('explorer-overview');
    showGraphMessage('Loading fixture…');
    updateDetails();
    if (active) void refreshGraph();
  });

  for (const button of modeButtons) {
    button.addEventListener('click', () => {
      mode = button.dataset.mode as Mode;
      if (graph && !graph[mode].nodes.some(node => node.key === selected)) selected = undefined;
      pressed(modeButtons, 'mode', mode);
      renderGraph();
    });
  }

  function setLayer(next: Layer) {
    layer = next;
    pressed(layerButtons, 'layer', layer);
    graphScroll.scrollTo(0, 0);
    renderGraph();
  }

  for (const button of layerButtons) {
    button.addEventListener('click', () => setLayer(button.dataset.layer as Layer));
  }
  graphRetry.addEventListener('click', refreshGraph);
  showAll.addEventListener('click', () => {
    setLayer('all');
    layerButtons[0].focus();
  });
  ruleToggle.addEventListener('change', renderGraph);
  patchFile.addEventListener('change', displayPatch);
  reviewError.querySelector('button')?.addEventListener('click', refreshReview);
  updateDetails();

  const observer = new IntersectionObserver(([entry]) => {
    if (!entry.isIntersecting) return;
    observer.disconnect();
    active = true;
    void refreshGraph();
  }, { rootMargin: '240px' });
  observer.observe(root);
}
