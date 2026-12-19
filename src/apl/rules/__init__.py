"""Phase 2 rules. Each rule is a module with RULE_ID and check(Inventory) -> RuleResult."""

from __future__ import annotations

from apl.models import Inventory, RuleResult
from apl.rules import (
    apl001_overscoped,
    apl002_shared_credential,
    apl004_no_owner,
    apl005_secret_hygiene,
    apl006_unjustified_permission,
    apl007_exceeds_purpose,
    apl010_no_approval_gate,
    apl011_no_conditional_access,
    apl013_unreviewed_admin_consent,
)
from apl.rules.signin_evidence import add_sign_in_evidence

RULES = [
    apl001_overscoped,
    apl002_shared_credential,
    apl004_no_owner,
    apl005_secret_hygiene,
    apl006_unjustified_permission,
    apl007_exceeds_purpose,
    apl010_no_approval_gate,
    apl011_no_conditional_access,
    apl013_unreviewed_admin_consent,
]


def run_rules(inv: Inventory) -> RuleResult:
    out = RuleResult()
    for rule in RULES:
        out.extend(rule.check(inv))
    add_sign_in_evidence(inv, out)
    return out