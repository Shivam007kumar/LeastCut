"""
Self-contained static HTML report for LeastCut.

render_html_report(...) -> str

Uses jinja2.Environment(autoescape=True) — mandatory XSS protection for all
principal names, policy IDs, workflow names, and domains. The report embeds
a JSON graph payload (nodes/edges/paths/actions) ready for the web viewer.
"""

from __future__ import annotations

import json

from jinja2 import Environment, select_autoescape

from leastcut.evaluator.iam_eval import evaluate_action
from leastcut.models import (
    AttackPath,
    CutResult,
    EscalationRule,
    EvalRequest,
    IAMPrincipal,
    ObservedUsage,
    VerificationReport,
    WorkflowSpec,
)

_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>LeastCut Report</title>
<style>
  :root {
    --bg: #f6f8fa; --card: #ffffff; --text: #1f2328; --muted: #656d76;
    --accent: #0969da; --danger: #cf222e; --ok: #1a7f37; --warn: #9a6700;
    --border: #d0d7de;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #0d1117; --card: #161b22; --text: #e6edf3; --muted: #8b949e;
      --accent: #4493f8; --danger: #f85149; --ok: #3fb950; --warn: #d29922;
      --border: #30363d;
    }
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; padding: 2rem; background: var(--bg); color: var(--text);
    font-family: -apple-system, "Segoe UI", Roboto, sans-serif; line-height: 1.5;
  }
  h1 { font-size: 1.6rem; margin: 0 0 1.5rem; }
  h2 { font-size: 1.15rem; margin: 2rem 0 .75rem; color: var(--accent); }
  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 1rem; }
  .card {
    background: var(--card); border: 1px solid var(--border); border-radius: 8px;
    padding: 1rem;
  }
  .card .label { color: var(--muted); font-size: .8rem; text-transform: uppercase; letter-spacing: .05em; }
  .card .value { font-size: 1.6rem; font-weight: 700; margin-top: .25rem; }
  .card .value.ok { color: var(--ok); } .card .value.bad { color: var(--danger); }
  .card .value.warn { color: var(--warn); }
  table { border-collapse: collapse; width: 100%; background: var(--card); border: 1px solid var(--border); border-radius: 8px; overflow: hidden; font-size: .875rem; }
  th, td { text-align: left; padding: .5rem .75rem; border-bottom: 1px solid var(--border); vertical-align: top; }
  th { background: rgba(125,125,125,.12); font-weight: 600; }
  tr:last-child td { border-bottom: none; }
  .pill { display: inline-block; padding: .1rem .5rem; border-radius: 999px; font-size: .75rem; font-weight: 600; }
  .pill.ok { background: var(--ok); color: #fff; }
  .pill.bad { background: var(--danger); color: #fff; }
  .pill.warn { background: var(--warn); color: #fff; }
  code { background: rgba(125,125,125,.15); padding: .1rem .3rem; border-radius: 4px; font-size: .85em; }
  .banner { border: 1px solid var(--danger); background: var(--card); border-left: 4px solid var(--danger); padding: .75rem 1rem; border-radius: 6px; margin: 1rem 0; }
  footer { margin-top: 3rem; color: var(--muted); font-size: .8rem; }
</style>
</head>
<body>
<h1>LeastCut — Least-Privilege Report</h1>

{% if not verified %}<div class="banner">⚠️ <strong>Cut NOT verified</strong> — {{ n_broken }} broken usage(s), {{ n_remaining }} remaining attack path(s). Do not apply these patches.</div>{% endif %}

<div class="cards">
  <div class="card"><div class="label">Principals</div><div class="value">{{ principals | length }}</div></div>
  <div class="card"><div class="label">Workflows</div><div class="value">{{ workflows | length }}</div></div>
  <div class="card"><div class="label">Rules loaded</div><div class="value">{{ rules | length }}</div></div>
  <div class="card"><div class="label">Attack paths (pre-cut)</div><div class="value {{ 'warn' if attack_paths else 'ok' }}">{{ attack_paths | length }}</div></div>
  <div class="card"><div class="label">Paths after cut</div><div class="value {{ 'bad' if n_remaining else 'ok' }}">{{ n_remaining }}</div></div>
  <div class="card"><div class="label">Cut cost</div><div class="value">{{ cut_cost }}</div></div>
  <div class="card"><div class="label">Verified</div><div class="value {{ 'ok' if verified else 'bad' }}">{{ 'yes' if verified else 'NO' }}</div></div>
</div>

<h2>Attack Paths (pre-cut)</h2>
{% if attack_paths %}
<table>
<tr><th>Source</th><th>Target rule</th><th>Type</th><th>Hops</th><th>Chain</th></tr>
{% for p in attack_paths %}
<tr>
  <td><code>{{ p.source }}</code></td>
  <td><code>{{ p.target }}</code></td>
  <td>{{ p.path_type }}</td>
  <td>{{ p.hops }}</td>
  <td>{{ p.path_nodes | join(' → ') }}</td>
</tr>
{% endfor %}
</table>
{% else %}<p>No active attack paths.</p>{% endif %}

<h2>Cut Actions</h2>
{% if actions %}
<table>
<tr><th>Type</th><th>Target</th><th>Details</th><th>Cost</th></tr>
{% for a in actions %}
<tr>
  <td>{{ a.type }}</td>
  <td><code>{{ a.target }}</code></td>
  <td>{{ a.details }}</td>
  <td>{{ a.cost }}</td>
</tr>
{% endfor %}
</table>
{% else %}<p>No cut actions.</p>{% endif %}

<h2>gh-aw Workflow Audit</h2>
{% if workflows %}
<table>
<tr><th>Workflow</th><th>Toolsets</th><th>Bash</th><th>Network</th><th>id-token:write</th></tr>
{% for w in workflows %}
<tr>
  <td><code>{{ w.id }}</code></td>
  <td>{{ w.toolsets | join(', ') }}</td>
  <td>{{ w.bash }}</td>
  <td>{{ w.network | join(', ') }}</td>
  <td>{{ 'yes' if w.id_token_write else 'no' }}</td>
</tr>
{% endfor %}
</table>
{% else %}<p>No workflows scanned.</p>{% endif %}

<h2>Synthesized Grants (safety)</h2>
{% if synthesized %}
<ul>
{% for s in synthesized %}<li><code>{{ s.principal }}</code>: <code>{{ s.action }}</code> on <code>{{ s.resource }}</code></li>{% endfor %}
</ul>
{% else %}<p>None — no observed usage was newly granted.</p>{% endif %}

<script id="leastcut-graph-payload" type="application/json">{{ payload | safe }}</script>

<footer>Generated by LeastCut. Embedded JSON payload: see #leastcut-graph-payload (for the web viewer).</footer>
</body>
</html>
"""


def _env() -> Environment:
    """Build the jinja2 environment with autoescaping enforced."""
    return Environment(
        autoescape=select_autoescape(enabled_extensions=("html", "xml"), default=True),
        auto_reload=False,
    )


def _script_safe_json(value: object) -> str:
    """Serialize JSON safely for an HTML script raw-text element."""
    return (
        json.dumps(value, default=str)
        .replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def render_html_report(
    principals: list[IAMPrincipal],
    rules: list[EscalationRule],
    workflows: list[WorkflowSpec] | None = None,
    usage: list[ObservedUsage] | None = None,
    cut: CutResult | None = None,
    report: VerificationReport | None = None,
    attack_paths: list[AttackPath] | None = None,
) -> str:
    """
    Render a self-contained static HTML report.

    All untrusted values (principal names, rule names, workflow names,
    domains) pass through jinja2 autoescaping. The JSON payload additionally
    escapes HTML-sensitive characters as JSON unicode escapes before it is
    marked safe for the script raw-text element.
    """
    wfs = list(workflows or [])
    usages = list(usage or [])
    paths = list(attack_paths or [])
    verified = bool(report.verified) if report is not None else True
    remaining = list(report.remaining_attack_paths) if report is not None else []

    # Synthesized grants (usage not allowed pre-cut)
    p_map = {p.id: p for p in principals}
    synthesized: list[dict[str, str]] = []
    for u in usages:
        p = p_map.get(u.principal_or_workflow_id)
        if p is None:
            continue
        for action, resource in u.iam_calls:
            req = EvalRequest(principal_id=p.id, action=action, resource=resource)
            if not evaluate_action(p, req).allowed:
                synthesized.append(
                    {"principal": p.id, "action": action, "resource": resource}
                )

    # Embedded JSON graph payload for the Milestone 6 web viewer.
    edges: list[dict[str, str]] = []
    seen_edges: set[tuple[str, str, str]] = set()

    def add_edge(source: str, target: str, edge_type: str) -> None:
        key = (source, target, edge_type)
        if key not in seen_edges:
            seen_edges.add(key)
            edges.append({"source": source, "target": target, "type": edge_type})

    for path in paths:
        for index, (source, target) in enumerate(
            zip(path.path_nodes, path.path_nodes[1:])
        ):
            if path.path_type == "cross-plane" and index == 0:
                edge_type = "OIDC_TRUSTS"
            else:
                edge_type = "ASSUMES"
            add_edge(source, target, edge_type)
        source = path.path_nodes[-1] if path.path_nodes else path.source
        add_edge(source, path.target, "CAN_ESCALATE")

    payload_obj = {
        "summary": {
            "principals": len(principals),
            "workflows": len(wfs),
            "rules": len(rules),
            "attack_paths": len(paths),
            "remaining_after_cut": len(remaining),
            "verified": verified,
            "cut_cost": cut.total_cost if cut is not None else 0.0,
        },
        "nodes": [
            {"id": p.id, "label": "Principal", "name": p.name, "kind": p.kind}
            for p in principals
        ]
        + [
            {"id": w.id, "label": "Workflow", "name": w.name} for w in wfs
        ]
        + [
            {"id": r.id, "label": "Rule", "name": r.name} for r in rules
        ],
        "edges": edges,
        "attack_paths": [
            {
                "source": p.source,
                "target": p.target,
                "hops": p.hops,
                "path_type": p.path_type,
                "path_nodes": p.path_nodes,
                "rule_ids": p.rule_ids,
            }
            for p in paths
        ],
        "actions": [
            {
                "type": a.action_type,
                "target": a.target_id,
                "details": a.details,
                "cost": a.cost,
            }
            for a in (cut.actions if cut is not None else [])
        ],
    }
    payload = _script_safe_json(payload_obj)

    actions = [
        {
            "type": a.action_type,
            "target": a.target_id,
            "details": json.dumps(a.details, default=str),
            "cost": a.cost,
        }
        for a in (cut.actions if cut is not None else [])
    ]

    tmpl = _env().from_string(_TEMPLATE)
    return tmpl.render(
        principals=principals,
        workflows=[
            {
                "id": w.id,
                "toolsets": w.toolsets,
                "bash": w.bash_allowed,
                "network": w.network_allowed,
                "id_token_write": w.id_token_write,
            }
            for w in wfs
        ],
        rules=rules,
        attack_paths=[
            {
                "source": p.source,
                "target": p.target,
                "path_type": p.path_type,
                "hops": p.hops,
                "path_nodes": p.path_nodes,
            }
            for p in paths
        ],
        actions=actions,
        verified=verified,
        n_remaining=len(remaining),
        n_broken=len(report.broken_usages) if report is not None else 0,
        cut_cost=cut.total_cost if cut is not None else 0.0,
        synthesized=synthesized,
        payload=payload,
    )
