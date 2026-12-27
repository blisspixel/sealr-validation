"""Synthetic installation receipts. No wheels, release downloads or installation."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import install_evidence as evidence


def sample():
    item = json.loads((evidence.ROOT / "artifacts.json").read_bytes())["artifacts"][0]
    result = {
        "schema": "sealr.pypa-wheel-source-example.v1",
        "source_deleted_before_python": True,
        "source_sha256": item["sha256"],
        "artifact_sha256": item["expected"]["artifact_sha256"],
        "installed_files": item["expected"]["plan_entries"] + 1,
        "archive_tree_sha256": "1" * 64,
        "install_plan_sha256": "2" * 64,
        "realization_sha256": "3" * 64,
    }
    case = {
        "project": item["project"],
        "filename": item["filename"],
        "inspect": dict(result, raw_materialized=False),
        "materialize": dict(result, raw_materialized=True),
    }
    return {
        "schema": evidence.REPORT,
        "project": item["project"],
        "artifacts": [case],
        "checkout": {"commit": "a" * 40},
        "origin": {"kind": "local"},
        "native_mismatch_refusals": ["worker-version", "worker-target", "worker-abi"],
    }


class EvidenceTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.report = self.root / "report.json"
        self.receipt = self.root / "installation.json"
        checkout = patch.object(evidence, "checkout", return_value={"commit": "a" * 40})
        checkout.start()
        self.addCleanup(checkout.stop)

    def test_local_round_trip_and_tampering(self):
        data = json.dumps(sample()).encode()
        self.report.write_bytes(data)
        evidence.verify(self.root, "deepr", export=True)
        evidence.verify(self.root, "deepr")
        with self.assertRaises(FileExistsError):
            evidence.verify(self.root, "deepr", export=True)
        with self.assertRaises(ValueError):
            evidence.verify(self.root, "all")
        for changed in (
            data + b" ",
            data[:-1],
            b'{"schema":1,"schema":2}',
            b"x" * (evidence.LIMIT + 1),
        ):
            self.report.write_bytes(changed)
            with self.assertRaises(ValueError):
                evidence.verify(self.root, "deepr")
        self.report.write_bytes(data)
        self.receipt.write_text("{}")
        with self.assertRaises(ValueError):
            evidence.verify(self.root, "deepr")
        self.receipt.unlink()
        self.receipt.mkdir()
        with self.assertRaises(ValueError):
            evidence.verify(self.root, "deepr")

    def test_incomplete_or_divergent(self):
        for mutate in (
            lambda r: r["artifacts"].clear(),
            lambda r: r["artifacts"].append(r["artifacts"][0]),
            lambda r: r.update(schema="old"),
            lambda r: r["native_mismatch_refusals"].pop(),
            lambda r: r["checkout"].update(commit="b" * 40),
            lambda r: r["artifacts"][0]["inspect"].update(installed_files=0),
            lambda r: r["artifacts"][0]["inspect"].update(
                source_deleted_before_python=False
            ),
            lambda r: r["artifacts"][0]["materialize"].update(raw_materialized=False),
            lambda r: r["artifacts"][0]["materialize"].update(
                realization_sha256="4" * 64
            ),
        ):
            doc = sample()
            mutate(doc)
            with self.assertRaises(ValueError):
                evidence.manifest(json.dumps(doc).encode(), "deepr")

    def test_ci_must_match_recorded_commit_and_run(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(evidence.provenance(), {"kind": "local"})
            os.environ.update(
                GITHUB_ACTIONS="true",
                GITHUB_JOB="linux-handoff",
                GITHUB_RUN_ID="12",
                GITHUB_RUN_ATTEMPT="2",
                GITHUB_REPOSITORY="blisspixel/sealr-validation",
                GITHUB_SHA="a" * 40,
            )
            doc = sample()
            doc["origin"] = evidence.provenance()
        self.assertEqual(
            evidence.manifest(json.dumps(doc).encode(), "deepr")["origin"]["attempt"],
            "2",
        )
        for field, value in (
            ("job", "publisher"),
            ("run", "13"),
            ("attempt", "0"),
            ("sha", "b" * 40),
        ):
            changed = dict(doc, origin=dict(doc["origin"], **{field: value}))
            with self.assertRaises(ValueError):
                evidence.manifest(json.dumps(changed).encode(), "deepr")


if __name__ == "__main__":
    unittest.main()
