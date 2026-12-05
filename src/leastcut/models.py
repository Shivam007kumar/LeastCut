"""
LeastCut Pydantic v2 data models.

Frozen contract — do not modify field names or types without updating oracle.py.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

# ---------------------------------------------------------------------------
# IAM Policy building blocks
# ---------------------------------------------------------------------------


class PolicyStatement(BaseModel):
    """A single statement from an IAM policy document."""

    sid: str = ""
    effect: Literal["Allow", "Deny"] = "Allow"
    # Action / NotAction are mutually exclusive in real IAM; we keep both for
    # parsing flexibility and handle the precedence in the evaluator.
    actions: list[str] = Field(default_factory=list)
    not_actions: list[str] = Field(default_factory=list)
    resources: list[str] = Field(default_factory=list)
    not_resources: list[str] = Field(default_factory=list)
    # Conditions: outer key = operator (StringEquals, DateGreaterThan, …),
    # inner dict = condition-key → value-or-list.
    conditions: dict[str, dict[str, Any]] = Field(default_factory=dict)
    # Trust-policy principal block: service → list[arn], e.g.
    # {"Service": ["lambda.amazonaws.com"], "AWS": ["arn:aws:iam::…:role/…"]}
    principals: dict[str, list[str]] = Field(default_factory=dict)


class PolicyDocument(BaseModel):
    """An IAM policy document containing one or more statements."""

    id: str
    name: str = ""
    arn: str = ""
    statements: list[PolicyStatement] = Field(default_factory=list)
    # True when this is an AWS-managed policy (arn:aws:iam::aws:policy/…).
    managed_by_aws: bool = False
    # True when a snapshot exposed the policy ARN but omitted its document.
    # Evaluators must over-approximate this unknown content for security scans.
    content_unknown: bool = False
    # Source file path and line span (populated by terraform_hcl.py).
    source_path: str = ""
    start_line: int = 0
    end_line: int = 0


# ---------------------------------------------------------------------------
# IAM Principal
# ---------------------------------------------------------------------------


class IAMPrincipal(BaseModel):
    """An AWS IAM principal: user, role, or group."""

    id: str
    name: str
    kind: Literal["user", "role", "group"]
    arn: str = ""
    # Static HCL can construct an ARN before the provider account is known.
    account_id_inferred: bool = False
    attached_policies: list[PolicyDocument] = Field(default_factory=list)
    inline_policies: list[PolicyDocument] = Field(default_factory=list)
    # Permissions boundary: when set, only actions allowed by BOTH the
    # identity policies AND the boundary are permitted.
    permissions_boundary: PolicyDocument | None = None
    # Trust / assume-role policy (roles only).
    assume_role_policy: PolicyDocument | None = None
    # Arbitrary resource tags (e.g. {"owner": "ml-team@example.com"}).
    tags: dict[str, str] = Field(default_factory=dict)


# ---------------------------------------------------------------------------
# Evaluation request / decision
# ---------------------------------------------------------------------------


class EvalRequest(BaseModel):
    """A single IAM evaluation request."""

    principal_id: str
    action: str
    resource: str = "*"
    # Arbitrary condition-context key-value pairs (e.g. aws:RequestedRegion).
    context: dict[str, Any] = Field(default_factory=dict)


class EvalDecision(BaseModel):
    """Result of evaluating a single IAM action against a principal."""

    allowed: bool
    explicit_deny: bool = False
    boundary_blocked: bool = False
    # SIDs of statements that matched (for diagnostics).
    matching_allow_sids: list[str] = Field(default_factory=list)
    matching_deny_sids: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Escalation rules (loaded from pathfinding.cloud YAML)
# ---------------------------------------------------------------------------


class EscalationPermission(BaseModel):
    """A single permission entry within an escalation rule."""

    permission: str
    # Textual description of resource constraints; used by the evaluator to
    # determine whether a resource is an AWS-managed policy ARN.
    resource_constraints: str | None = None
    # The target service for iam:PassRole checks (e.g. "lambda.amazonaws.com").
    # Populated by the rules loader when a PassedToService condition is implied.
    passed_to_service: str | None = None


class EscalationRule(BaseModel):
    """
    One privilege-escalation path from pathfinding.cloud.

    The evaluator checks ONLY required_permissions; additional_permissions are
    intentionally ignored (they are recon / CLI helpers, not minimum requirements).
    """

    id: str
    name: str = ""
    category: str = ""
    services: list[str] = Field(default_factory=list)
    description: str = ""
    required_permissions: list[EscalationPermission] = Field(default_factory=list)
    additional_permissions: list[EscalationPermission] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# OIDC risk finding
# ---------------------------------------------------------------------------


class OIDCRiskFinding(BaseModel):
    """GitHub OIDC trust analysis result for a single IAM role."""

    role_id: str
    issuer: str
    allowed_subjects: list[str] = Field(default_factory=list)
    audience_validated: bool = False
    allows_wildcard_org: bool = False
    allows_wildcard_repo: bool = False
    allows_fork_pr: bool = False
    risk_level: Literal["none", "low", "medium", "high", "critical"] = "low"
    reasons: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# gh-aw workflow specs
# ---------------------------------------------------------------------------


class LockJobSpec(BaseModel):
    """A single compiled job from a gh-aw .lock.yml file."""

    job_id: str
    # List of action references (uses: owner/action@sha or @ref).
    uses: list[str] = Field(default_factory=list)
    unpinned_actions: list[str] = Field(default_factory=list)
    local_actions: list[str] = Field(default_factory=list)
    id_token_write: bool = False
    permissions: dict[str, str] = Field(default_factory=dict)


class WorkflowSpec(BaseModel):
    """
    Parsed gh-aw agentic workflow specification.

    Populated from the .md frontmatter; id_token_write is derived from
    the matching .lock.yml activation job.
    """

    id: str
    name: str = ""
    source_path: str = ""
    # GitHub Actions permissions declared in frontmatter.
    permissions: dict[str, str] = Field(default_factory=dict)
    # Declared toolsets (e.g. ["default", "actions", "issues"]).
    toolsets: list[str] = Field(default_factory=list)
    # bash_allowed: False | True | list[str] (glob patterns of allowed commands).
    bash_allowed: bool | list[str] = False
    # Network domains the workflow may contact.
    network_allowed: list[str] = Field(default_factory=list)
    # Whether the activation job in the lock file declares id-token: write.
    id_token_write: bool = False
    # Whether this workflow invokes safe-outputs declarations.
    safe_outputs: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Observed usage (for cut verification)
# ---------------------------------------------------------------------------


class ObservedUsage(BaseModel):
    """
    # Recorded runtime usage for a principal or workflow.
    # Used by verify_cut to confirm a cut does not remove needed access.
    """

    principal_or_workflow_id: str
    # (action, resource) pairs observed in CloudTrail / test harness.
    iam_calls: list[tuple[str, str]] = Field(default_factory=list)
    # Tools the workflow actually invoked.
    tools_used: list[str] = Field(default_factory=list)
    # Network domains the workflow actually contacted.
    domains_used: list[str] = Field(default_factory=list)
    # FinOps/CUR 2.0 owner email attribution for this principal (optional).
    owner: str = ""


# ---------------------------------------------------------------------------
# Attack graph
# ---------------------------------------------------------------------------


class AttackEdge(BaseModel):
    """A directed edge in the attack graph."""

    source: str
    target: str
    edge_type: str  # CAN_ESCALATE | ASSUMES | OIDC_TRUSTS
    rule_id: str = ""


class AttackPath(BaseModel):
    """
    A path in the attack graph from a source node to a target escalation rule.
    """

    source: str
    target: str
    hops: int = 1
    # Ordered list of node IDs on the path (source … target).
    path_nodes: list[str] = Field(default_factory=list)
    path_type: str = ""  # e.g. "direct", "cross-plane"
    # Rule IDs involved in this escalation path.
    rule_ids: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Cut actions and results
# ---------------------------------------------------------------------------


class CutAction(BaseModel):
    """
    A single remediation action proposed by the solver.

    action_type values:
      remove_statement – remove a matching statement from a policy
      add_condition    – add a restricting condition to a statement
      add_owner_tag    – add an owner email tag to a principal
      trim_toolsets    – reduce workflow toolsets to a safe subset
      trim_network     – remove excess network_allowed entries
      restrict_bash    – narrow bash_allowed
    """

    action_type: str
    target_id: str
    details: dict[str, Any] = Field(default_factory=dict)
    cost: float = 0.0


class CutResult(BaseModel):
    """
    The output of the solver: proposed CutActions + modified policy/workflow objects.
    """

    actions: list[CutAction] = Field(default_factory=list)
    modified_policies: list[PolicyDocument] = Field(default_factory=list)
    modified_workflows: list[WorkflowSpec] = Field(default_factory=list)
    # Human-readable explanation of each cut decision.
    explanations: list[str] = Field(default_factory=list)
    # Total cost score of all cut actions.
    total_cost: float = 0.0
    # Raw patch strings (unified diff or JSON patch) for file-level patching.
    patches: dict[str, Any] = Field(default_factory=dict)
    # Usage observations that were already denied before a strict cut began.
    unsatisfied_usages: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Verification report
# ---------------------------------------------------------------------------


class VerificationReport(BaseModel):
    """
    Result of verify_cut: confirms a cut is both sound (no remaining escalations)
    and complete (no observed usage broken).
    """

    verified: bool
    remaining_attack_paths: list[AttackPath] = Field(default_factory=list)
    broken_usages: list[str] = Field(default_factory=list)
    reasons: list[str] = Field(default_factory=list)
    # True when the cut was rolled back due to failed verification.
    rolled_back: bool = False
