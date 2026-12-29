"""Unit tests and planted negative controls for the paired batch-handoff harness (#13)."""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import compare as bh  # noqa: E402


def _make_refusals() -> list[dict[str, Any]]:
    return [
        {"kind": kind, "refused": True, "input_preserved": True, "dest_created": False}
        for kind in bh.REQUIRED_REFUSALS
    ]


def _make_record(
    project: str,
    origin: str,
    retention: str,
    arm: str,
    block: int,
    total_sec: float,
    staging_sec: float,
    *,
    realization: str = "realization-abc",
) -> dict[str, Any]:
    return {
        "project": project,
        "origin": origin,
        "retention": retention,
        "arm": arm,
        "block": block,
        "run_class": "warmup" if block == 0 else "measured",
        "identities": {
            "source_sha256": f"src-{project}",
            "archive_tree_sha256": f"tree-{project}",
            "artifact_sha256": f"art-{project}",
            "install_plan_sha256": f"plan-{project}",
            "canonical_view_sha256": f"view-{project}",
            "canonical_receipt_sha256": f"rcpt-{project}",
            "realization_sha256": realization,
            "member_inventory_sha256": f"inv-{project}",
        },
        "timings": {
            "admission_seconds": 0.4,
            "verification_seconds": 0.2,
            "staging_seconds": staging_sec,
            "installer_seconds": 0.5,
            "audit_seconds": 0.2,
            "cleanup_seconds": 0.1,
            "total_seconds": total_sec,
        },
        "counts": {
            "members_staged": 198,
            "staged_bytes": 500_000,
            "read_calls": 198 if arm == "per_member" else 0,
            "batch_calls": 0 if arm == "per_member" else 4,
            "retained_paths_requested": 64 if retention == "retained" else 0,
            "retained_hits": 64 if retention == "retained" else 0,
            "retained_bytes": 200_000 if retention == "retained" else 0,
            "unretained_reads": 134 if retention == "retained" else 198,
        },
        "peak_rss_bytes": 24 * 1024 * 1024,
        "wheel_deleted_before_install": True,
        "post_boundary_wheel_opens": 0,
        "audit_passed": True,
        "surviving_children": 0,
    }


def _clean_report() -> dict[str, Any]:
    records: list[dict[str, Any]] = []
    for origin in bh.ORIGIN_MODES:
        for retention in bh.RETENTION_MODES:
            for block in range(0, 5):
                pm_tot = 22.0 + (block * 0.2)
                br_tot = 4.5 + (block * 0.05)
                records.append(_make_record("recon", origin, retention, "per_member", block, pm_tot, pm_tot - 1.4))
                records.append(_make_record("recon", origin, retention, "batch_read", block, br_tot, br_tot - 1.4))
    return {"records": records, "refusals": _make_refusals()}


class TestBatchHandoff(unittest.TestCase):
    def test_alternating_schedule_balances_first_position_and_separates_warmup(self) -> None:
        sched = bh.build_schedule(projects=("deepr", "primr", "recon"), measured_blocks=4, include_warmup=True)
        # 3 projects * 2 origins * 2 retentions * 5 blocks (0..4) * 2 arms = 120 runs
        self.assertEqual(len(sched), 120)
        warmups = [r for r in sched if r["run_class"] == "warmup"]
        measured = [r for r in sched if r["run_class"] == "measured"]
        self.assertEqual(len(warmups), 24)
        self.assertEqual(len(measured), 96)

        first_per_member = sum(1 for r in measured if r["position_in_block"] == 0 and r["arm"] == "per_member")
        first_batch_read = sum(1 for r in measured if r["position_in_block"] == 0 and r["arm"] == "batch_read")
        self.assertEqual(first_per_member, first_batch_read)

    def test_clean_paired_report_verifies_all_four_strata(self) -> None:
        summary = bh.evaluate_report(_clean_report())
        self.assertTrue(summary["assurance_passed"])
        self.assertEqual(summary["overall_verdict"], "verified")
        self.assertEqual(len(summary["strata"]), 4)
        for stratum in summary["strata"]:
            self.assertEqual(stratum["measured_blocks"], 4)
            self.assertEqual(stratum["verdict"], "batch_read_faster")
            self.assertGreater(stratum["paired_speedup_ratio"]["median"], 4.0)

    def test_negative_control_identity_mismatch_fails_assurance(self) -> None:
        report = _clean_report()
        report["records"][3]["identities"]["install_plan_sha256"] = "tampered-plan"
        summary = bh.evaluate_report(report)
        self.assertFalse(summary["assurance_passed"])
        self.assertEqual(summary["overall_verdict"], "failed_assurance")
        self.assertTrue(any("install_plan_sha256" in f for f in summary["assurance_failures"]))
        self.assertTrue(all(s["verdict"] == "failed_assurance" for s in summary["strata"]))

    def test_negative_control_inspect_vs_materialize_realization_drift_fails(self) -> None:
        report = _clean_report()
        for rec in report["records"]:
            if rec["origin"] == "materialize":
                rec["identities"]["realization_sha256"] = "drifted-realization"
        summary = bh.evaluate_report(report)
        self.assertFalse(summary["assurance_passed"])
        self.assertTrue(any("realization_sha256" in f for f in summary["assurance_failures"]))

    def test_negative_control_missing_refusal_fixture_fails(self) -> None:
        report = _clean_report()
        report["refusals"] = [r for r in report["refusals"] if r["kind"] != "worker-abi"]
        summary = bh.evaluate_report(report)
        self.assertFalse(summary["assurance_passed"])
        self.assertTrue(any("worker-abi" in f for f in summary["assurance_failures"]))

    def test_negative_control_post_boundary_wheel_open_fails(self) -> None:
        report = _clean_report()
        report["records"][2]["post_boundary_wheel_opens"] = 1
        summary = bh.evaluate_report(report)
        self.assertFalse(summary["assurance_passed"])
        self.assertTrue(any("deletion boundary" in f for f in summary["assurance_failures"]))

    def test_negative_control_retention_cap_exceeded_fails(self) -> None:
        report = _clean_report()
        bad = copy.deepcopy(report)
        bad["records"][4]["counts"]["retained_paths_requested"] = 65
        summary = bh.evaluate_report(bad)
        self.assertFalse(summary["assurance_passed"])
        self.assertTrue(any("public cap" in f for f in summary["assurance_failures"]))

    def test_negative_control_single_block_and_overlapping_iqr_are_undecided(self) -> None:
        # Single measured block cannot claim speedup.
        single = {
            "records": [
                _make_record("recon", "inspect", "unretained", "per_member", 1, 20.0, 18.0),
                _make_record("recon", "inspect", "unretained", "batch_read", 1, 5.0, 3.0),
            ],
            "refusals": _make_refusals(),
        }
        s_res = bh.evaluate_report(single)
        self.assertTrue(s_res["assurance_passed"])
        self.assertEqual(s_res["strata"][0]["verdict"], "undecided")

        # Overlapping noisy distributions across 4 blocks must also be undecided.
        noisy = {
            "records": [
                _make_record("recon", "inspect", "unretained", "per_member", 1, 10.0, 8.0),
                _make_record("recon", "inspect", "unretained", "batch_read", 1, 12.0, 10.0),
                _make_record("recon", "inspect", "unretained", "per_member", 2, 12.0, 10.0),
                _make_record("recon", "inspect", "unretained", "batch_read", 2, 9.0, 7.0),
                _make_record("recon", "inspect", "unretained", "per_member", 3, 9.5, 7.5),
                _make_record("recon", "inspect", "unretained", "batch_read", 3, 11.0, 9.0),
                _make_record("recon", "inspect", "unretained", "per_member", 4, 11.5, 9.5),
                _make_record("recon", "inspect", "unretained", "batch_read", 4, 9.5, 7.5),
            ],
            "refusals": _make_refusals(),
        }
        n_res = bh.evaluate_report(noisy)
        self.assertTrue(n_res["assurance_passed"])
        self.assertEqual(n_res["strata"][0]["verdict"], "undecided")


if __name__ == "__main__":
    unittest.main()
