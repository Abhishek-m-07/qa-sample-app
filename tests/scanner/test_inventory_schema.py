"""jsonschema validation of the shipped inventories and of collector output."""

import copy
import json

import pytest
from _helpers import SCHEMA_DIR, load_inventory
from jsonschema import Draft202012Validator, ValidationError

SCHEMA = json.loads((SCHEMA_DIR / "inventory.schema.json").read_text(encoding="utf-8"))
VALIDATOR = Draft202012Validator(SCHEMA)


def test_schema_itself_is_valid():
    Draft202012Validator.check_schema(SCHEMA)


@pytest.mark.scanner
@pytest.mark.parametrize("name", ["acme", "globex"])
def test_shipped_inventory_conforms_to_schema(name):
    errors = sorted(VALIDATOR.iter_errors(load_inventory(name)), key=lambda e: list(e.path))
    assert not errors, "\n".join(f"{list(e.path)}: {e.message}" for e in errors)


@pytest.mark.scanner
def test_account_ids_are_unique_across_both_tenants():
    """Tenant isolation relies on tenants not sharing account ids."""
    acme = {a["account_id"] for a in load_inventory("acme")["accounts"]}
    globex = {a["account_id"] for a in load_inventory("globex")["accounts"]}
    assert acme.isdisjoint(globex)
    assert len(acme) == len(load_inventory("acme")["accounts"])


def mutate(path_edit):
    doc = copy.deepcopy(load_inventory("acme"))
    path_edit(doc)
    return doc


NEGATIVE = [
    pytest.param(lambda d: d.pop("snapshot_taken_at"), id="missing-snapshot_taken_at"),
    pytest.param(lambda d: d.__setitem__("snapshot_taken_at", "2026-11-01T00:00:00"), id="naive-timestamp"),
    pytest.param(lambda d: d.__setitem__("snapshot_taken_at", "yesterday"), id="non-iso-timestamp"),
    pytest.param(lambda d: d.__setitem__("accounts", []), id="no-accounts"),
    pytest.param(lambda d: d["accounts"][0].__setitem__("provider", "oracle"), id="unknown-provider"),
    pytest.param(lambda d: d["accounts"][0].pop("account_id"), id="missing-account_id"),
    pytest.param(
        lambda d: d["accounts"][0]["resources"]["s3_buckets"][0].pop("name"), id="bucket-without-name"
    ),
    pytest.param(
        lambda d: d["accounts"][0]["resources"]["iam_users"][0]["access_keys"][0].__setitem__(
            "status", "Pending"
        ),
        id="unknown-key-status",
    ),
    pytest.param(
        lambda d: d["accounts"][0]["resources"].__setitem__("network_security_groups", []),
        id="azure-collection-in-aws-account",
    ),
    pytest.param(lambda d: d["accounts"][0].__setitem__("simulated_latency_ms", -5), id="negative-latency"),
    pytest.param(lambda d: d.__setitem__("surprise", 1), id="unknown-top-level-key"),
]


@pytest.mark.scanner
@pytest.mark.parametrize("edit", NEGATIVE)
def test_schema_rejects_invalid_documents(edit):
    with pytest.raises(ValidationError):
        VALIDATOR.validate(mutate(edit))
