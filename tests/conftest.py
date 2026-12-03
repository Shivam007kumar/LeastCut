"""Shared pytest fixtures: data directory paths verified to exist on disk."""

from __future__ import annotations

from pathlib import Path

import pytest

# ---------------------------------------------------------------------------
# Root data directories
# ---------------------------------------------------------------------------

REPO_ROOT = Path(__file__).parent.parent
DATA_DIR = REPO_ROOT / "data"
RULES_DIR = DATA_DIR / "rules" / "pathfinding"
IAM_VULN_DIR = DATA_DIR / "datasets" / "iam-vulnerable"
TOOL_TESTING_DIR = IAM_VULN_DIR / "tool-testing"
PRIVESC_PATHS_DIR = IAM_VULN_DIR / "privesc-paths"
GHAW_SAMPLES_DIR = DATA_DIR / "datasets" / "ghaw-samples"


@pytest.fixture(scope="session")
def rules_dir() -> Path:
    assert RULES_DIR.exists(), f"rules dir missing: {RULES_DIR}"
    return RULES_DIR


@pytest.fixture(scope="session")
def iam_vuln_dir() -> Path:
    assert IAM_VULN_DIR.exists(), f"iam-vulnerable dir missing: {IAM_VULN_DIR}"
    return IAM_VULN_DIR


@pytest.fixture(scope="session")
def tool_testing_dir() -> Path:
    assert TOOL_TESTING_DIR.exists(), f"tool-testing dir missing: {TOOL_TESTING_DIR}"
    return TOOL_TESTING_DIR


@pytest.fixture(scope="session")
def privesc_paths_dir() -> Path:
    assert PRIVESC_PATHS_DIR.exists(), f"privesc-paths dir missing: {PRIVESC_PATHS_DIR}"
    return PRIVESC_PATHS_DIR


@pytest.fixture(scope="session")
def ghaw_samples_dir() -> Path:
    assert GHAW_SAMPLES_DIR.exists(), f"ghaw-samples dir missing: {GHAW_SAMPLES_DIR}"
    return GHAW_SAMPLES_DIR


# ---------------------------------------------------------------------------
# Per-file fixture helpers (verify disk presence at collection time)
# ---------------------------------------------------------------------------

def _tf(relpath: str) -> Path:
    p = IAM_VULN_DIR / relpath
    assert p.exists(), f"fixture file missing: {p}"
    return p


# False-positive TF fixtures
FP1_TF = _tf("tool-testing/fp1-allow-and-deny-same-policy.tf")
FP2_TF = _tf("tool-testing/fp2-allow-and-deny-multiple-policies.tf")
FP3_TF = _tf("tool-testing/fp3-deny.tf")
FP4_TF = _tf("tool-testing/fp4-NonExploitableResourceConstraint.tf")
FP5_TF = _tf("tool-testing/fp5-NonExploitableConditionConstraint.tf")

# False-negative TF fixtures
FN1_TF = _tf("tool-testing/fn1-privesc3-multiple-policies.tf")
FN2_TF = _tf("tool-testing/fn2-ExploitableResourceConstraint.tf")
FN3_TF = _tf("tool-testing/fn3-ExploitableConditionConstraint.tf")
FN4_TF = _tf("tool-testing/fn4-ExploitableNotAction.tf")

# Shared variables TF fixture
TOOL_TESTING_VARS_TF = _tf("tool-testing/variables.tf")

# ghaw sample pairs
GHAW_PAIRS: list[tuple[str, str]] = [
    ("agent-job-health", "agent-job-health"),
    ("auto-triage-issues", "auto-triage-issues"),
    ("aw-failure-investigator", "aw-failure-investigator"),
    ("aw-issue-clustering", "aw-issue-clustering"),
    ("ci-coach", "ci-coach"),
    ("claude-code-user-docs-review", "claude-code-user-docs-review"),
    ("daily-action-setup-security-audit", "daily-action-setup-security-audit"),
    ("daily-assign-issue-to-user", "daily-assign-issue-to-user"),
    ("daily-documentation-diagram", "daily-documentation-diagram"),
    ("daily-safe-output-optimizer", "daily-safe-output-optimizer"),
    ("daily-safe-outputs-conformance", "daily-safe-outputs-conformance"),
    ("daily-security-red-team", "daily-security-red-team"),
    ("deepsec-security-scan", "deepsec-security-scan"),
    ("developer-docs-consolidator", "developer-docs-consolidator"),
    ("weekly-network-domains-audit", "weekly-network-domains-audit"),
]

for md_stem, lock_stem in GHAW_PAIRS:
    md_path = GHAW_SAMPLES_DIR / f"{md_stem}.md"
    lock_path = GHAW_SAMPLES_DIR / f"{lock_stem}.lock.yml"
    assert md_path.exists(), f"ghaw .md missing: {md_path}"
    assert lock_path.exists(), f"ghaw .lock.yml missing: {lock_path}"
