#!/usr/bin/env python3
"""Refresh the static demo from the checkout's verified, offline fixture cuts."""

from __future__ import annotations

import difflib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

DEMO = Path(__file__).resolve().parents[1]
REPO = DEMO.parent
RULES = REPO / "data/rules/pathfinding"
REAL = REPO / "data/real_scan"
sys.path[:0] = [str(REPO), str(REPO / "src")]

from benchmarks.run_benchmarks import IAM_VULN, TF_VARS
from leastcut.cli import _collect_source_files, _parse_static_terraform
from leastcut.evaluator.iam_eval import evaluate_action
from leastcut.evaluator.states import can_assume_role
from leastcut.graph.loader import _role_accepts_oidc
from leastcut.models import EvalRequest, ObservedUsage
from leastcut.parsers.ghaw_md import parse_ghaw_markdown
from leastcut.parsers.rules import load_pathfinding_rules
from leastcut.parsers.terraform_hcl import parse_terraform_files
from leastcut.parsers.usage import normalize_usage_targets, parse_usage_jsonl
from leastcut.report.pr_markdown import render_pr_markdown
from leastcut.solver.diff import apply_all_cut_actions
from leastcut.solver.patchgen import generate_patches
from leastcut.solver.pathfinder import find_attack_paths
from leastcut.solver.rollback_cut import DEFAULT_NOW, compute_rollback_cut
from leastcut.solver.verify_cut import _EMAIL_RE, _has_bedrock_permission, verify_cut

ORIGIN = "https://github.com/Shivam007kumar/LeastCut"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read(path):
    return path.read_text(encoding="utf-8")


def run(*args):
    environment = {**os.environ, "COLUMNS": "110", "NO_COLOR": "1", "TERM": "dumb"}
    result = subprocess.run(
        args, cwd=REPO, env=environment, capture_output=True, text=True, encoding="utf-8"
    )
    require(result.returncode == 0, f"{' '.join(map(str, args))} failed:\n{result.stdout}{result.stderr}")
    return result.stdout


def real_inputs():
    principals, _ = _parse_static_terraform(REAL / "infra", None)
    workflows = [parse_ghaw_markdown(path) for path in sorted((REAL / "workflows").glob("*.md"))]
    usages = parse_usage_jsonl(REAL / "usage/telemetry.jsonl", strict=True)
    originals, emitted_paths = _collect_source_files(REAL, REAL / "workflows", None)
    return principals, workflows, usages, originals, emitted_paths


def iam_inputs():
    principals, originals = [], {}
    for directory in ("privesc-paths", "tool-testing"):
        files = sorted((IAM_VULN / directory).glob("*.tf"))
        parsed, _ = parse_terraform_files(files, variables=TF_VARS)
        principals.extend(parsed)
        originals.update({path: read(path) for path in files})

    probes = (
        ("s3:GetObject", "arn:aws:s3:::legitimate-bucket/object"),
        ("ec2:DescribeInstances", "*"),
    )
    usages = []
    for principal in principals:
        calls = [
            (action, resource)
            for action, resource in probes
            if evaluate_action(
                principal,
                EvalRequest(principal_id=principal.id, action=action, resource=resource),
                now_iso=DEFAULT_NOW,
            ).allowed
        ]
        if calls:
            usages.append(ObservedUsage(principal_or_workflow_id=principal.id, iam_calls=calls))
    return principals, [], usages, originals, {}


def unified_diff(path, original, patched):
    lines = difflib.unified_diff(
        original.splitlines(keepends=True),
        patched.splitlines(keepends=True),
        fromfile=f"a/{path}",
        tofile=f"b/{path}",
    )
    return "".join(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n" for line in lines)


def capture_real_review(originals, emitted_paths, totals):
    with TemporaryDirectory(prefix="leastcut-demo-") as tmp:
        patched = Path(tmp) / "patched"
        review = Path(tmp) / "review.md"
        usage = REAL / "usage/telemetry.jsonl"
        cli = (sys.executable, "-B", "-m", "leastcut.cli")
        run(*cli, "scan", REAL)
        output = run(*cli, "cut", "--strict", REAL, "--usage", usage, "--out-dir", patched, "--pr-md", review)
        verified = run(*cli, "verify", patched, "--usage", usage)
        require("Wrote and re-verified" in output, "Real Scan did not re-verify emitted sources")
        require("Verified: 0 escalations, usages preserved, owner tags present." in verified,
                "Real Scan verify did not confirm usage preservation and zero paths")
        table = re.search(r"(?m)^ *Cut Result *\n┏[^\n]*\n[\s\S]*?^└[^\n]*┘$", output)
        require(table is not None, "Real Scan CLI did not emit the Cut Result table")
        rows = {key.strip(): value.strip() for key, value in re.findall(r"(?m)^│([^│]+)│([^│]+)│$", table[0])}
        require(rows == {
            "Attack paths (pre-cut)": str(totals["beforePaths"]),
            "Remaining paths": str(totals["afterPaths"]),
            "Cut actions": str(totals["cutActions"]),
            "Total cost": f'{totals["totalCost"]:g}',
            "Verification": "verified",
            "Broken usages": "0",
            "Strict mode": "enabled",
            "Unsatisfied pre-cut usage": "0",
        }, f"Real Scan CLI totals differ from the export: {rows}")

        changed = {path: read(patched / relative) for path, relative in emitted_paths.items()}
        return (
            {path: content for path, content in changed.items() if content != originals[path]},
            read(review),
            "\n".join(line.rstrip() for line in table[0].splitlines()) + "\n",
        )


def source_path(value, fixture):
    return Path(value).resolve().relative_to(fixture).as_posix() if value else ""


def snapshot(fixture, principals, workflows, rules, usages, paths):
    nodes, edges = {}, set()

    def node(kind, identifier, name, **properties):
        key = f"{kind}:{identifier}"
        datum = {"key": key, "id": identifier, "kind": kind, "name": name or identifier, "properties": properties}
        require(nodes.setdefault(key, datum) == datum, f"Conflicting definitions for {key}")
        return key

    def edge(source, target, kind, label):
        edges.add((source, target, kind, label))

    for rule in rules:
        node("rule", rule.id, rule.name, category=rule.category, services=rule.services)

    roles = [principal for principal in principals if principal.kind == "role"]
    oidc_roles = [role for role in roles if _role_accepts_oidc(role, DEFAULT_NOW)]
    for workflow in workflows:
        key = node(
            "workflow", workflow.id, workflow.name, source=source_path(workflow.source_path, fixture),
            permissions=workflow.permissions, idTokenWrite=workflow.id_token_write,
            toolsets=workflow.toolsets, network=workflow.network_allowed, bash=workflow.bash_allowed,
        )
        if workflow.id_token_write:
            for role in oidc_roles:
                edge(key, f"principal:{role.id}", "oidc", "Candidate OIDC trust")

    for principal in principals:
        owner = principal.tags.get("owner", "")
        key = node(
            "principal", principal.id, principal.name, identityType=principal.kind, arn=principal.arn,
            tags=principal.tags, ownerFinding=_has_bedrock_permission(principal) and not _EMAIL_RE.fullmatch(owner),
        )
        documents = [
            *(("attached", doc) for doc in principal.attached_policies),
            *(("inline", doc) for doc in principal.inline_policies),
        ]
        if principal.permissions_boundary is not None:
            documents.append(("boundary", principal.permissions_boundary))
        for relationship, policy in documents:
            identity = f"{principal.id}/{policy.id}" if relationship == "inline" else policy.id
            policy_key = node(
                "policy", identity, policy.name or policy.id, policyId=policy.id, arn=policy.arn,
                source=source_path(policy.source_path, fixture), statementCount=len(policy.statements),
                awsManaged=policy.managed_by_aws, contentUnknown=policy.content_unknown,
            )
            edge(key, policy_key, "policy", {"attached": "Attached policy", "inline": "Inline policy",
                                            "boundary": "Permissions boundary"}[relationship])
        for role in roles:
            if principal.id != role.id and can_assume_role(principal, role, now_iso=DEFAULT_NOW):
                edge(key, f"principal:{role.id}", "assumes", "Assumes role")

    for usage in usages:
        identifier = usage.principal_or_workflow_id
        observations = [
            ("principal", "IAM call", action, resource) for action, resource in usage.iam_calls
        ] + [
            ("workflow", "Tool", tool, "") for tool in usage.tools_used
        ] + [
            ("workflow", "Domain", domain, "") for domain in usage.domains_used
        ]
        for kind, usage_type, label, resource in observations:
            target = node("usage", f"{kind}/{identifier}/{usage_type}/{label}/{resource}", label,
                          observation=usage_type, resource=resource)
            edge(f"{kind}:{identifier}", target, "usage", label)

    chains = []
    for path in paths:
        hops = [
            f"{'workflow' if index == 0 and path.path_type == 'cross-plane' else 'principal'}:{identifier}"
            for index, identifier in enumerate(path.path_nodes)
        ]
        target = f"rule:{path.target}"
        require(path.source == path.path_nodes[0] and path.hops == len(hops), f"Invalid path: {path}")
        for index, (source, destination) in enumerate(zip(hops, hops[1:] + [target])):
            if destination == target:
                edge(source, destination, "escalates", "Modeled escalation")
            elif index == 0 and path.path_type == "cross-plane":
                edge(source, destination, "oidc", "Candidate OIDC trust")
            else:
                edge(source, destination, "assumes", "Assumes role")
        chains.append({
            "source": hops[0], "target": target, "pathNodes": hops, "hops": path.hops,
            "type": path.path_type, "ruleIds": [f"rule:{rule}" for rule in path.rule_ids],
        })

    for source, target, *_ in edges:
        require(source in nodes and target in nodes, f"Dangling edge: {source} → {target}")
    for path in chains:
        require(all(key in nodes for key in path["ruleIds"]), f"Dangling rule: {path}")

    return {
        "nodes": [nodes[key] for key in sorted(nodes)],
        "edges": [
            dict(source=source, target=target, kind=kind, label=label)
            for source, target, kind, label in sorted(edges)
        ],
        "attackPaths": sorted(chains, key=lambda path: (path["source"], path["target"], path["pathNodes"])),
    }


def export(fixture_id, fixture, revision, rules):
    real = fixture == REAL
    principals, workflows, usages, originals, emitted_paths = real_inputs() if real else iam_inputs()
    usages, unresolved = normalize_usage_targets(usages, principals, workflows, strict=True)
    require(not unresolved, f"{fixture_id}: unresolved usage targets {unresolved}")
    before_paths = find_attack_paths(principals, rules, workflows, now_iso=DEFAULT_NOW)
    cut = compute_rollback_cut(principals, rules, usages, workflows, strict=True)
    report = verify_cut(cut, principals, rules, usages, workflows, strict_usage_matching=True)
    require(report.verified and not report.broken_usages and not cut.unsatisfied_usages,
            f"{fixture_id}: verification failed: {report.reasons + cut.unsatisfied_usages}")
    after_principals, after_workflows = apply_all_cut_actions(principals, workflows, cut.actions)
    after_paths = find_attack_paths(after_principals, rules, after_workflows, now_iso=DEFAULT_NOW)
    require(after_paths == report.remaining_attack_paths, f"{fixture_id}: path totals differ from verification")
    totals = {
        "beforePaths": len(before_paths),
        "afterPaths": len(after_paths),
        "cutActions": len(cut.actions),
        "totalCost": round(cut.total_cost, 8),
        "preservedCalls": sum(len(usage.iam_calls) for usage in usages),
        "preservedTools": sum(len(usage.tools_used) for usage in usages),
        "preservedDomains": sum(len(usage.domains_used) for usage in usages),
        "brokenUsages": len(report.broken_usages),
    }
    expected_paths = (3, 0) if real else (310, 0)
    require((totals["beforePaths"], totals["afterPaths"]) == expected_paths,
            f"{fixture_id}: expected path totals {expected_paths}, got {totals}")
    if real:
        expected = {
            ("cross-plane", ("ci-triage", "github-deploy"), "iam-001"),
            ("direct", ("github-deploy",), "iam-001"),
            ("direct", ("ai-agent",), "lambda-001"),
        }
        require({(p.path_type, tuple(p.path_nodes), p.target) for p in before_paths} == expected,
                "Real Scan paths differ from the three expected routes")
    else:
        require((totals["cutActions"], totals["preservedCalls"]) == (256, 22), f"IAM totals differ: {totals}")

    before = snapshot(fixture, principals, workflows, rules, usages, before_paths)
    after = snapshot(fixture, after_principals, after_workflows, rules, usages, after_paths)
    active_edges = {frozenset(edge.items()) for edge in after["edges"]}
    removed = [edge for edge in before["edges"] if frozenset(edge.items()) not in active_edges]
    after_keys = {node["key"] for node in after["nodes"]}
    require(all(e["source"] in after_keys and e["target"] in after_keys for e in removed),
            f"{fixture_id}: removed edge with missing endpoints")
    require(sum(edge["kind"] == "usage" for edge in after["edges"]) ==
            totals["preservedCalls"] + totals["preservedTools"] + totals["preservedDomains"],
            f"{fixture_id}: inconsistent observed usage count")
    require(not any(edge["kind"] == "usage" for edge in removed), f"{fixture_id}: removed observed usage")
    after["removedEdges"] = removed

    actions = []
    for action in cut.actions:
        targets = [
            node["key"] for node in before["nodes"]
            if node["kind"] in ("principal", "workflow", "policy")
            and (node["id"] == action.target_id or node["properties"].get("policyId") == action.target_id)
        ]
        workflow_action = action.action_type in ("trim_toolset", "trim_domain")
        policy_action = action.action_type in ("replace_policy", "remove_statement")
        kind = "workflow" if workflow_action else "policy" if policy_action else "principal"
        targets = [key for key in targets if key.startswith(f"{kind}:")]
        require(targets, f"{fixture_id}: dangling action {action}")
        actions.append(dict(type=action.action_type, target=action.target_id, nodeKeys=targets,
                            details=action.details, cost=action.cost))

    metadata = {"schemaVersion": 1, "revision": revision, "fixtureId": fixture_id}
    graph = {
        **metadata,
        "fixturePath": fixture.relative_to(REPO).as_posix(),
        "evaluationInstant": DEFAULT_NOW,
        "strict": True,
        "summary": totals,
        "cutActions": actions,
        "verification": {
            "verified": report.verified,
            "basis": "reparsed emitted sources" if real else "in-memory strict cut",
            "brokenUsages": report.broken_usages,
            "unsatisfiedUsages": cut.unsatisfied_usages,
        },
        "before": before,
        "after": after,
    }

    if real:
        patched, markdown, terminal = capture_real_review(originals, emitted_paths, totals)
    else:
        patched = generate_patches(cut, originals, principals)
        markdown = render_pr_markdown(
            principals, rules, workflows, usages, cut=cut, report=report,
            patches={path.relative_to(fixture): content for path, content in patched.items()},
            attack_paths=before_paths,
        )
    require(patched, f"{fixture_id}: no patches generated")
    patches = []
    for path, content in sorted(patched.items()):
        relative = path.relative_to(fixture).as_posix()
        diff = unified_diff(relative, originals[path], content)
        require(content.strip() and diff.startswith(f"--- a/{relative}\n+++ b/{relative}\n@@ "),
                f"{fixture_id}: empty or invalid patch for {relative}")
        patches.append({"path": relative, "unifiedDiff": diff})
    for label, value in (
        ("IAM principals scanned", len(principals)),
        ("gh-aw workflows scanned", len(workflows)),
        ("Escalation rules loaded", len(rules)),
        ("Attack paths before cut", totals["beforePaths"]),
        ("Attack paths after cut", totals["afterPaths"]),
        ("Verification status", "✅ verified"),
        ("Total cut cost", f"{cut.total_cost:g}"),
        ("Cut actions", totals["cutActions"]),
    ):
        require(f"| {label} | {value} |" in markdown.splitlines(), f"{fixture_id}: wrong report total for {label}")
    require(markdown.count("<details><summary>") == len(patches), f"{fixture_id}: report patch count mismatch")
    review = {**metadata, "patches": patches, "prMarkdown": markdown}
    if real:
        review["terminal"] = terminal

    return graph, review


def notices(revision):
    entries = [
        (
            "Bishop Fox iam-vulnerable fixture",
            "https://github.com/BishopFox/iam-vulnerable",
            "data/datasets/iam-vulnerable/LICENSE",
        ),
        (
            "GitHub Agentic Workflows samples (referenced benchmark)",
            "https://github.com/github/gh-aw",
            "data/datasets/ghaw-samples/LICENSE",
        ),
        (
            "pathfinding.cloud AWS rule library",
            "https://pathfinding.cloud/",
            "data/rules/pathfinding/LICENSE",
        ),
    ]
    sections = ["LeastCut public demo notices", f"Real Scan fixture and telemetry: {ORIGIN}/tree/{revision}/data/real_scan"]
    for title, upstream, license_path in entries:
        sections.append(f"{title}\n{upstream}\n{ORIGIN}/blob/{revision}/{license_path}\n\n{read(REPO / license_path).strip()}")
    sections.append(
        "Barlow Semi Condensed (regular, semibold)\n"
        "Copyright 2017 The Barlow Project Authors (https://github.com/jpt/barlow)\n"
        "https://fontsource.org/fonts/barlow-semi-condensed\n\n"
        "IBM Plex Mono (regular)\n"
        "Copyright 2017 IBM Corp. All rights reserved.\n"
        "https://fontsource.org/fonts/ibm-plex-mono\n\n"
        "Both fonts are licensed under the SIL Open Font License, Version 1.1.\n"
        "https://openfontlicense.org/\n\n"
        + FONT_LICENSE
    )
    return "\n\n".join(sections) + "\n"


def main():
    revision = run("git", "rev-parse", "HEAD").strip()
    rules = load_pathfinding_rules(RULES, cloud="aws")
    require(rules, "Bundled AWS rules are missing")

    outputs = {}
    for fixture_id, fixture in (("real-scan", REAL), ("iam-vulnerable", IAM_VULN)):
        graph, review = export(fixture_id, fixture, revision, rules)
        for name, payload in (("graph", graph), ("review", review)):
            outputs[f"{fixture_id}/{name}.json"] = json.dumps(
                payload, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False
            ) + "\n"
        summary = graph["summary"]
        print(f"{fixture_id}: {summary['beforePaths']} → {summary['afterPaths']} paths, "
              f"{summary['cutActions']} actions, {summary['preservedCalls']} preserved calls")
    outputs["notices.txt"] = notices(revision)

    destination = DEMO / "public/demo"
    with TemporaryDirectory(prefix=".export-", dir=DEMO) as temporary:
        staging = Path(temporary)
        for name, content in outputs.items():
            staged = staging / name
            staged.parent.mkdir(parents=True, exist_ok=True)
            staged.write_text(content, encoding="utf-8")
        for name in outputs:
            target = destination / name
            target.parent.mkdir(parents=True, exist_ok=True)
            (staging / name).replace(target)


# The two fonts share this license. Keep it available for offline exports before npm install.
FONT_LICENSE = """
-----------------------------------------------------------
SIL OPEN FONT LICENSE Version 1.1 - 26 February 2007
-----------------------------------------------------------

PREAMBLE
The goals of the Open Font License (OFL) are to stimulate worldwide
development of collaborative font projects, to support the font creation
efforts of academic and linguistic communities, and to provide a free and
open framework in which fonts may be shared and improved in partnership
with others.

The OFL allows the licensed fonts to be used, studied, modified and
redistributed freely as long as they are not sold by themselves. The
fonts, including any derivative works, can be bundled, embedded,
redistributed and/or sold with any software provided that any reserved
names are not used by derivative works. The fonts and derivatives,
however, cannot be released under any other type of license. The
requirement for fonts to remain under this license does not apply
to any document created using the fonts or their derivatives.

DEFINITIONS
"Font Software" refers to the set of files released by the Copyright
Holder(s) under this license and clearly marked as such. This may
include source files, build scripts and documentation.

"Reserved Font Name" refers to any names specified as such after the
copyright statement(s).

"Original Version" refers to the collection of Font Software components as
distributed by the Copyright Holder(s).

"Modified Version" refers to any derivative made by adding to, deleting,
or substituting -- in part or in whole -- any of the components of the
Original Version, by changing formats or by porting the Font Software to a
new environment.

"Author" refers to any designer, engineer, programmer, technical
writer or other person who contributed to the Font Software.

PERMISSION & CONDITIONS
Permission is hereby granted, free of charge, to any person obtaining
a copy of the Font Software, to use, study, copy, merge, embed, modify,
redistribute, and sell modified and unmodified copies of the Font
Software, subject to the following conditions:

1) Neither the Font Software nor any of its individual components,
in Original or Modified Versions, may be sold by itself.

2) Original or Modified Versions of the Font Software may be bundled,
redistributed and/or sold with any software, provided that each copy
contains the above copyright notice and this license. These can be
included either as stand-alone text files, human-readable headers or
in the appropriate machine-readable metadata fields within text or
binary files as long as those fields can be easily viewed by the user.

3) No Modified Version of the Font Software may use the Reserved Font
Name(s) unless explicit written permission is granted by the corresponding
Copyright Holder. This restriction only applies to the primary font name as
presented to the users.

4) The name(s) of the Copyright Holder(s) or the Author(s) of the Font
Software shall not be used to promote, endorse or advertise any
Modified Version, except to acknowledge the contribution(s) of the
Copyright Holder(s) and the Author(s) or with their explicit written
permission.

5) The Font Software, modified or unmodified, in part or in whole,
must be distributed entirely under this license, and must not be
distributed under any other license. The requirement for fonts to
remain under this license does not apply to any document created
using the Font Software.

TERMINATION
This license becomes null and void if any of the above conditions are
not met.

DISCLAIMER
THE FONT SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT
OF COPYRIGHT, PATENT, TRADEMARK, OR OTHER RIGHT. IN NO EVENT SHALL THE
COPYRIGHT HOLDER BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY,
INCLUDING ANY GENERAL, SPECIAL, INDIRECT, INCIDENTAL, OR CONSEQUENTIAL
DAMAGES, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
FROM, OUT OF THE USE OR INABILITY TO USE THE FONT SOFTWARE OR FROM
OTHER DEALINGS IN THE FONT SOFTWARE.
""".strip()


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        sys.exit(f"Demo export failed: {error}")
