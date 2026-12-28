#!/usr/bin/env python3
"""Offline advisory policy bound to the exact Cargo.lock package set."""

import argparse
import hashlib
import json
import re
from datetime import date, datetime, timezone
from pathlib import Path

p = argparse.ArgumentParser()
p.add_argument("--lock", type=Path, default=Path("Cargo.lock"))
p.add_argument("--snapshot", type=Path, default=Path("security/advisory-snapshot.json"))
a = p.parse_args()
lock = a.lock.read_bytes()
snapshot = json.loads(a.snapshot.read_text())
if (
    snapshot.get("schema_version") != 1
    or snapshot.get("cargo_lock_sha256") != hashlib.sha256(lock).hexdigest()
):
    raise SystemExit("advisory snapshot is not pinned to Cargo.lock")
if not isinstance(snapshot.get("advisories"), list) or not isinstance(
    snapshot.get("exemptions"), list
):
    raise SystemExit("invalid advisory policy")

locked = set(
    re.findall(r'^name = "([^"]+)"\nversion = "([^"]+)"$', lock.decode(), re.MULTILINE)
)
if not locked:
    raise SystemExit("no packages found in Cargo.lock")

affecting = {}
for advisory in snapshot["advisories"]:
    if (
        not isinstance(advisory, dict)
        or set(advisory) != {"id", "package", "affected_versions"}
        or not isinstance(advisory["affected_versions"], list)
        or not advisory["affected_versions"]
    ):
        raise SystemExit("invalid advisory")
    if advisory["id"] in affecting:
        raise SystemExit("duplicate advisory")
    affecting[advisory["id"]] = any(
        (advisory["package"], version) in locked
        for version in advisory["affected_versions"]
    )

today = datetime.now(timezone.utc).date()
exempt = set()
for exemption in snapshot["exemptions"]:
    if (
        not isinstance(exemption, dict)
        or set(exemption) != {"id", "rationale", "expires_on"}
        or exemption["id"] not in affecting
        or exemption["id"] in exempt
        or not isinstance(exemption["rationale"], str)
        or not exemption["rationale"].strip()
    ):
        raise SystemExit("invalid exemption")
    try:
        expires_on = date.fromisoformat(exemption["expires_on"])
    except (TypeError, ValueError):
        raise SystemExit("invalid exemption") from None
    if expires_on < today:
        raise SystemExit(f"expired exemption: {exemption['id']}")
    exempt.add(exemption["id"])

for advisory_id, affects_lock in affecting.items():
    if affects_lock and advisory_id not in exempt:
        raise SystemExit(f"unresolved advisory: {advisory_id}")
print("Rust advisory policy: PASS")
