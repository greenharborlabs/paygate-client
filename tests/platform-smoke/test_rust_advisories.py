"""The advisory gate must honour versions, exemptions, and expiry dates."""

import json
import subprocess
import sys
from hashlib import sha256
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
LOCK = '[[package]]\nname = "demo"\nversion = "1.0.0"\n'
EXEMPTION = {"id": "A-1", "rationale": "not reachable", "expires_on": "2999-01-01"}


@pytest.mark.parametrize(
    ("versions", "exemptions", "expected"),
    [
        (["1.0.0"], [], "unresolved advisory: A-1"),
        (["0.9.0"], [], None),
        (["1.0.0"], [EXEMPTION], None),
        (
            ["1.0.0"],
            [{**EXEMPTION, "expires_on": "2020-01-01"}],
            "expired exemption: A-1",
        ),
        (["1.0.0"], [{**EXEMPTION, "expires_on": "later"}], "invalid exemption"),
        (["1.0.0"], [{**EXEMPTION, "rationale": " "}], "invalid exemption"),
        ([], [], "invalid advisory"),
    ],
)
def test_advisory_gate(
    tmp_path: Path, versions: list, exemptions: list, expected: str | None
) -> None:
    lock, snapshot = tmp_path / "Cargo.lock", tmp_path / "snapshot.json"
    lock.write_text(LOCK)
    snapshot.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "cargo_lock_sha256": sha256(lock.read_bytes()).hexdigest(),
                "advisories": [
                    {"id": "A-1", "package": "demo", "affected_versions": versions}
                ],
                "exemptions": exemptions,
            }
        )
    )
    result = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts/check-rust-advisories.py"),
            "--lock",
            str(lock),
            "--snapshot",
            str(snapshot),
        ],
        capture_output=True,
        text=True,
    )
    assert (result.returncode == 0) is (expected is None)
    if expected:
        assert expected in result.stderr
