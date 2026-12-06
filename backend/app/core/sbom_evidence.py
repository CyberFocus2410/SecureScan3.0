"""Canonical SBOM properties used by persistence, reporting and coverage."""
from hashlib import sha256
import json


COMPONENT_SCOPES = ("prod", "dev", "optional")
INVENTORY_FIELDS = ("name", "version", "ecosystem", "purl", "license", "is_direct", "scope", "depth")


def serialize_component(row):
    payload = {field: getattr(row, field) for field in INVENTORY_FIELDS}
    payload["vulnerabilities_count"] = row.vulnerabilities_count
    return payload


def component_inventory_digest(components):
    # Compare a multiset of values, preserving repeated installations and excluding mutable enrichment.
    records = sorted(json.dumps([component[field] for field in INVENTORY_FIELDS], separators=(",", ":"))
                     for component in components)
    return sha256(json.dumps(records, separators=(",", ":")).encode()).hexdigest()
