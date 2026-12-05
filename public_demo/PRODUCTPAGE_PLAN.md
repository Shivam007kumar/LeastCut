# LeastCut product page

For an engineer reviewing an IAM or workflow change, put the cut on the first screen. Let them follow a modeled escalation path, sever it, then inspect the source diff and the calls that still work.

## Page map and copy

```text
+---------------------------------------------------------------------+
| LeastCut                Quickstart   Explorer   Benchmarks   GitHub |
+----------------------------------+----------------------------------+
| Cut the escalation path          | Workflow      IAM role      Rule |
| from CI to AWS.                  |      interactive attack trace    |
| Summary / demo and GitHub links  | Dataset / Strict Cut / Replay    |
+----------------------------------+----------------------------------+
| Quickstart       [GitHub PR Action] [Python] [Docker]               |
|                  command                                       Copy |
+---------------------------------------------------------------------+
| Where to use LeastCut     workflow trust       Terraform review     |
|                           Bedrock ownership    repository triage    |
+---------------------------------------------------------------------+
| From scan to PR           five steps       [Terminal] [review.md]   |
+---------------------------------------------------------------------+
| Graph explorer            dataset / state / layer                   |
| Workflow   IAM role   Policy   Rule   | Overview / Inspector        |
|                                      | Patch diffs / PR Markdown    |
+---------------------------------------------------------------------+
| Verified scale            fixture / public corpora / stress / tests |
+---------------------------------------------------------------------+
| What verification covers        | How LeastCut fits                 |
| Operator guide   Fixture results   Public benchmarks   GitHub       |
+---------------------------------------------------------------------+
```

**Header and hero.** Use the navigation labels above. H1 “Cut the escalation path from CI to AWS.” Deck “Trace a GitHub agentic workflow through OIDC into AWS IAM. Review the source patch and check that your recorded calls, tools and network domains still work.” Primary “Explore the live demo” targets `#explorer`. Secondary “View on GitHub” opens [the repository](https://github.com/Shivam007kumar/LeastCut).

**Quickstart.** Anchor the three tabs at `#quickstart` beneath the hero. Show the tool name, prerequisite and a “Copy” button beside each selectable command. Give Docker separate build and scan buttons.

| Tab | Instruction | Clipboard text |
| --- | --- | --- |
| GitHub PR Action · curl | From the target repository, add the PR workflow. It writes `.github/workflows/leastcut-pr.yml`. | `mkdir -p .github/workflows && curl -fsSL https://raw.githubusercontent.com/Shivam007kumar/LeastCut/main/examples/leastcut-pr.yml -o .github/workflows/leastcut-pr.yml` |
| Python · pip | In an active Python 3.11–3.13 environment with Git installed, install LeastCut with the local explorer. | `python -m pip install 'leastcut[web] @ git+https://github.com/Shivam007kumar/LeastCut.git'` |
| Docker · build | From the LeastCut checkout, build the local image. | `docker build -t leastcut .` |
| Docker · scan | From the repository you want to inspect, run the scan. | `docker run --rm -v "$PWD:/work" leastcut scan /work` |

The raw workflow matched the checked-in example. The requested `python -m pip install 'git+https://github.com/Shivam007kumar/LeastCut.git#egg=leastcut[web]'` fails requirement parsing in this checkout’s pip 26.3. The Python tab uses its accepted direct-reference syntax with the same repository and extra. [PR workflow](../examples/leastcut-pr.yml) · [Package metadata](../pyproject.toml) · [Docker instructions](../GUIDE.md)

**Where to use LeastCut**

| Heading | Body |
| --- | --- |
| Trace agentic CI through OIDC | Follow a `gh-aw` workflow with `id-token: write` to a trusting AWS role. Inspect the escalation rule it can reach and check the workflow’s repository and ref. |
| Review Terraform IAM before merge | Supply resolved infrastructure with `--plan-json` and matching Terraform source with `--tf-dir`. Review the `--strict` cut in your pull request. |
| Give Bedrock spend an owner | Find principals allowed to use Bedrock or AgentCore that lack an email-format `owner` tag. Review the proposed owner for spend attribution. |
| Triage repositories in bulk | Use `bulk-scan` to compare findings and parse errors across projects. Open the JSON results to choose which repository to review first. |

**From scan to PR**

| Step | Caption |
| --- | --- |
| 01 Discover | Read Terraform, IAM exports and workflow definitions. |
| 02 Trace | Follow trust and permissions to an escalation rule. |
| 03 Strict Cut | Propose targeted denies and trim unused workflow access. |
| 04 Verify | Recheck paths and replay the supplied usage. |
| 05 PR Review | Inspect the patch and the review in the Actions job summary. |

Beside the steps, keep “Real Scan” fixed. `Terminal` shows the strict CLI’s `Cut Result` table. `review.md` shows the generated review with patch excerpts. Both read the Real Scan review export regardless of explorer selection. The workflow also comments on eligible same-repository PRs. Fork and Dependabot PRs use the summary.

## Visual system and interaction

Use the graph as an architectural drawing. Align labels to the node centers and leave space around the shared deploy-role junction. The rest of the page uses an open, left-aligned grid. Paper `#F0EDE8` for the page, surface `#FAF9F6` for the graph and code, ink `#1C1917` for text, crimson `#B91C1C` for escalation, verdigris `#0F766E` for preserved usage, amber `#B45309` for OIDC and ownership. Use a faint ink rule between controls. Distinguish edges by label, dash and endpoint as well as color.

Self-host Barlow Semi Condensed (regular and semibold) for text and display, IBM Plex Mono (regular) for identifiers, commands and tabular figures. H1 `clamp(2.75rem, 6vw, 5.5rem)`, body `1.125rem/1.5`, code `0.9375rem/1.5`, prose measure `62ch`. Cap the page at `76rem`. Below `48rem`, stack hook, trace, commands and inspector in reading order. Keep long code and the graph horizontally scrollable within their panels.

**Hero trace.** Start on Real Scan. Draw three left-to-right cubic Bézier segments with SVG `pathLength="1"`, `stroke-dasharray: 1`, and `stroke-dashoffset` moving from 1 to 0. An amber segment links `ci-triage` to `github-deploy`. Two crimson segments link `github-deploy` to `iam-001` and `ai-agent` to `lambda-001`. The candidate workflow path shares its final segment with the direct deploy-role path. On “Strict Cut”, retract the escalation overlay toward the cut, leave surviving trust visible, and settle the verdigris usage lines on `s3:GetObject` and `bedrock:InvokeModel`. Tick “Modeled paths” from 3 → 0. On IAM-Vulnerable, draw up to three actual IAM paths from its export, caption “Selected paths”, and tick the full count 310 → 0.

Stagger the trace over 900 ms, hold for 1.2 s, sever over 320 ms, then hold the result. “Replay” restarts it. “Loop” repeats until toggled off. A manual cut takes effect from any frame. Animate the two measured counter endpoints with a vertical transform. Pause offscreen. On scroll, reveal each pipeline step’s number and joining line once as it enters view. Keep caption text visible from first paint. Use CSS/SVG for motion and small native scripts for state. Under `prefers-reduced-motion: reduce`, start with a static before view, switch states instantly, and disable autoplay, looping and scroll reveals.

**Graph explorer.** Intro “Switch fixtures, inspect a role and read the patch that closed its modeled paths.” The browser draws and filters pre-exported JSON locally. Share the dataset selection with the hero. Offer “Real Scan (3 → 0)” and “IAM-Vulnerable (310 → 0)”, “Before cut” / “After cut” and “All”, “Cloud IAM”, “OIDC”, “Workflows”, “FinOps”. Cloud IAM shows IAM relationships, OIDC shows trust links and endpoints, Workflows isolates workflow nodes and their neighbors, and FinOps shows owner-tag findings or fixes and their associated usage. Keep totals fixture-wide. Put workflows, principals, policies and rules in stable lanes and use the existing hexagon, circle, square and diamond shapes. Show connected rules first. After the cut, distinguish removed edges from active edges and retain observed usage. The “Inspector” shows the selected node’s ID, properties, links and relevant cut actions for the active state. “Patch diffs” opens file-selectable unified diffs. “PR Markdown” opens the raw generated report.

Keep a surviving selection across before/after. On dataset change, reset the inspector, layer and mode. Fetch the selected graph once and its review on demand. Discard stale responses after a switch. Empty layer copy “No matching nodes. Show all layers.” Fetch failure “Couldn’t load this fixture. Retry.” Support arrow-key tab lists, a roving graph focus with Enter/Space to inspect, visible focus rings and a polite status for the final count or “Copied”. If clipboard access fails, keep the command selected for manual copy. Render report and diff strings via `textContent`.

## Verified scale and footer copy

| Strip text | Evidence |
| --- | --- |
| **310 → 0 modeled paths** · IAM-Vulnerable strict cut. All 22 baseline-allowed synthetic calls preserved. | [Fixture results](../benchmarks/RESULTS.md) |
| **375 gh-aw workflows** · Matching lock files yielded 2,781 compiled jobs. | [Public corpus](../benchmarks/PUBLIC_RESULTS.md) |
| **92 CloudGoat principals** · Static Terraform parsing found 81 pre-cut paths. | [CloudGoat run](../benchmarks/PUBLIC_RESULTS.md) |
| **5,000 generated roles** · 2,297 → 0 in 140.830s total wall time. The stress run counted pre-cut principal/rule pairs and remaining paths, with zero usage observations. | [Stress run](../benchmarks/PUBLIC_RESULTS.md) |
| **225 tests passed** · Repository test suite. | [Recorded test result](../README.md) |

**What verification covers.** “Preservation covers the observations you supply. OIDC paths are candidates. Confirm the workflow’s repository and ref against the trust policy. The model excludes organization SCPs, S3 and KMS resource policies, and live ABAC. Time conditions use the fixed instant `2026-12-03T00:00:00Z`.”

“For modules, `for_each`, `count` and computed locals, supply a saved Terraform plan with `--plan-json`. Provide matching source for edits and regenerate the plan to verify them. The local explorer computes a non-strict preview that can propose new grants. This page replays strict fixture cuts. Use the CLI’s `--strict` mode and representative telemetry for a production review.”

**How LeastCut fits.** “PMapper maps reachability among AWS identities. Cloudsplaining prioritizes risks in IAM policies. Prowler audits cloud posture and compliance. LeastCut proposes IAM and workflow source changes and checks them against supplied usage.” Use the tool links in the [README comparison](../README.md). For guide and benchmark links on the deployed site, resolve tracked paths against the verified GitHub origin and the export revision. Keep the demo CTA on-page.

## Build and export contract

Everything deployed lives inside `public_demo/`. Astro builds static HTML into `public_demo/dist/`. Cloudflare Workers Static Assets serves that directory with `public_demo/wrangler.jsonc`. Protect the repository-root `src/`, `tests/`, `web/`, `Dockerfile`, `GUIDE.md` and `pyproject.toml` from edits. At **implementation time only**, add `/public_demo/node_modules/`, `/public_demo/dist/` and `/public_demo/.astro/` to the root `.gitignore`. This is the sole root change. Keep Node tooling local and retain pytest’s existing `testpaths = ["tests"]` isolation.

```text
public_demo/
  PRODUCTPAGE_PLAN.md
  package.json
  package-lock.json
  astro.config.mjs
  wrangler.jsonc
  scripts/export_demo_data.py
  public/demo/real-scan/graph.json
  public/demo/real-scan/review.json
  public/demo/iam-vulnerable/graph.json
  public/demo/iam-vulnerable/review.json
  public/demo/notices.txt
  src/pages/index.astro
  src/components/HeroTrace.astro
  src/components/Quickstart.astro
  src/components/Pipeline.astro
  src/components/GraphExplorer.astro
  src/scripts/explorer.ts
  src/styles/site.css
```

**Export once, commit the snapshots.** From `public_demo/`, refresh with `../.venv/bin/python -B scripts/export_demo_data.py` using the checkout’s installed dependencies. Resolve fixture paths from the script location. Import the existing parsers, solver and report renderer read-only.

1. For `data/real_scan`, load `infra/`, `workflows/` and `usage/telemetry.jsonl`. Capture the README’s strict cut and verify sequence with a fresh temporary output directory, including the CLI table and emitted `review.md`. For `data/datasets/iam-vulnerable`, mirror the benchmark’s two separate, sorted parses of `privesc-paths/*.tf` and `tool-testing/*.tf` with its `TF_VARS`. Use its S3 and EC2 probe resources and keep only baseline-allowed calls. [Benchmark input construction](../benchmarks/run_benchmarks.py)
2. Load the bundled AWS rules. Use `find_attack_paths`, `compute_rollback_cut(strict=True)`, `verify_cut` and `apply_all_cut_actions` at `DEFAULT_NOW`. Build before/after nodes from each mode’s own objects. Derive path edges from ordered `path_nodes` plus the rule target. Include typed policy, candidate trust and observed-usage links. Derive removed edges by set difference. For IAM, use `generate_patches` and `render_pr_markdown` from that same verified model run. Compute true unified diffs of original vs emitted text for both fixtures. Use fixture-relative filenames.
3. Each `graph.json` carries schema version, repo revision, fixture ID and path, evaluation instant, strict mode, summary, cut actions, verification and `before`/`after` snapshots of nodes, typed edges and attack paths. Each `review.json` shares the revision and fixture ID and carries `patches[{path, unifiedDiff}]`, `prMarkdown` and, for Real Scan, `terminal`. Use type-qualified node keys, stable ordering and deterministic JSON. Preserve hop order. Collect fixture, rule and font licenses in `notices.txt`. Stage outputs and replace them only after checks pass.
4. Reject dangling IDs, mismatched report totals, empty patches, verification failures or broken usage. Require Real Scan 3 → 0 including the candidate OIDC path, IAM 310 → 0 with 256 actions and 22 preserved calls. The Real Scan CLI reparses emitted sources. The published IAM benchmark verifies the in-memory cut. Preserve those evidence labels.

**Clean build.** Lock Astro, Wrangler, `@fontsource/barlow-semi-condensed` and `@fontsource/ibm-plex-mono` in the local package. At build time, `index.astro` reads both graph files and embeds only each hero’s paths, usage labels and totals. Select IAM examples deterministically by source and rule. Component scripts handle tabs and motion. `explorer.ts` fetches full graphs and reports from `/demo/` on demand. Set Astro’s `output` to `'static'` and `outDir` to `'./dist'`. In Wrangler set `name` to `leastcut-public-demo`, `compatibility_date` to `2026-12-05` and `assets.directory` to `./dist`. Use an assets-only Worker without a script entry point. From `public_demo/`, `npm ci` then `npm run build` (`astro build`) consumes committed data in one pass. `npm run deploy` maps to `wrangler deploy`. [Astro configuration](https://docs.astro.build/en/reference/configuration-reference/) · [Workers Static Assets](https://developers.cloudflare.com/workers/static-assets/)

**Acceptance.** From the static build, exercise both fixtures, all filters, node inspection, both report tabs, Copy, replay and reduced motion with mouse and keyboard at phone and desktop widths. Every number, command and URL in product copy must match a repository source or verified fixture output. Check the raw workflow against the tracked file, smoke-test install commands and resolve every link before release. Confirm all assets resolve without FastAPI, CDN or credentials. At implementation handoff, run `python -m pytest -q` against the recorded 225-pass baseline and check the diff against the monorepo boundary.

**Design references, internal only.** Borrow the paired hero actions, install selector beside a browser playground, task-based navigation, terminal examples, workflow-to-result sequence and adjacent Copy control, respectively. Use original LeastCut artwork, type and copy. [LangGraph](https://www.langchain.com/langgraph) · [RelateDB](https://relatedb.ai/) · [Terraform](https://developer.hashicorp.com/terraform) · [Docker](https://www.docker.com/) · [gh-aw](https://github.github.io/gh-aw/) · [Prowler](https://prowler.com/)
