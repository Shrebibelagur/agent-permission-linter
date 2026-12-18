"""link_entra carries Conditional Access policies from the snapshot into the inventory."""

from datetime import UTC, datetime

from apl.collectors.entra import EntraSnapshot
from apl.collectors.link import link_entra
from apl.models import ConditionalAccessPolicy, Inventory


def _inventory() -> Inventory:
    return Inventory(generated_at=datetime.now(UTC))


def test_link_copies_conditional_access_policies() -> None:
    policy = ConditionalAccessPolicy.model_validate(
        {"id": "p1", "displayName": "Block agents", "state": "enabled"}
    )
    inv = _inventory()
    link_entra(inv, EntraSnapshot(source="mock", conditional_access_policies=[policy]))
    assert inv.conditional_access_policies == [policy]


def test_link_keeps_unknown_policies_unknown() -> None:
    inv = _inventory()
    link_entra(inv, EntraSnapshot(source="mock"))
    assert inv.conditional_access_policies is None


def test_link_keeps_zero_policies_distinct_from_unknown() -> None:
    inv = _inventory()
    link_entra(inv, EntraSnapshot(source="mock", conditional_access_policies=[]))
    assert inv.conditional_access_policies == []
