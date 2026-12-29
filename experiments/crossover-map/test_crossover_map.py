"""Offline contract, scheduling, gate, crossover, LOWO, and roundtrip tests."""

from __future__ import annotations

import copy
import ctypes
import hashlib
import importlib.util
import json
import math
import platform
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


CM = _load_module("crossover_map_analysis", HERE / "analysis.py")
RUN = _load_module("crossover_map_run", HERE / "run.py")


def _sha(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _synthetic_inventory() -> dict:
    """Deterministic 3-wheel inventory matching deepr/primr/recon size structure."""
    specs = (
        ("deepr", "deepr_research-2.50.11-py3-none-any.whl", 4_126_292, 832, 3),
        ("primr", "primr-1.39.13-py3-none-any.whl", 1_928_156, 546, 0),
        ("recon", "recon_tool-2.18.4-py3-none-any.whl", 840_034, 198, 1),
    )
    wheels = []
    for project, filename, src_bytes, members, oversized in specs:
        small_ws = [
            {"path": f"{project}.dist-info/METADATA", "size": 12_000, "sha256": _sha(f"{project}-meta")},
            {"path": f"{project}.dist-info/WHEEL", "size": 91, "sha256": _sha(f"{project}-wheel")},
            {"path": f"{project}.dist-info/RECORD", "size": 24_000, "sha256": _sha(f"{project}-rec")},
            {"path": f"{project}.dist-info/entry_points.txt", "size": 80, "sha256": _sha(f"{project}-ep")},
            {"path": f"{project}/a.py", "size": 512, "sha256": _sha(f"{project}-a")},
            {"path": f"{project}/b.py", "size": 1_024, "sha256": _sha(f"{project}-b")},
            {"path": f"{project}/c.py", "size": 2_048, "sha256": _sha(f"{project}-c")},
            {"path": f"{project}/d.py", "size": 4_096, "sha256": _sha(f"{project}-d")},
        ]
        large_members = [
            {
                "path": f"{project}/large_{i}.bin",
                "size": (320_000 if i < oversized else 96_000),
                "sha256": _sha(f"{project}-large-{i}"),
            }
            for i in range(4)
        ]
        mixed_ws = small_ws + large_members
        mixed_ret = [m for m in mixed_ws if m["size"] <= CM.RETENTION_MAX_MEMBER_BYTES]
        one_pass_ws = [
            {"path": f"{project}/m_{i:04d}.py", "size": 1_500, "sha256": _sha(f"{project}-m-{i}")}
            for i in range(members)
        ]
        one_pass_ret = one_pass_ws[:64]
        wheels.append(
            {
                "project": project,
                "filename": filename,
                "source_bytes": src_bytes,
                "source_sha256": _sha(f"{project}-src"),
                "inventory_sha256": _sha(f"{project}-inv"),
                "regular_members": members,
                "total_uncomp_bytes": sum(m["size"] for m in one_pass_ws),
                "expected_artifact_sha256": _sha(f"{project}-art"),
                "expected_plan_entries": members,
                "workloads": {
                    "one_pass_install": {
                        "working_set_count": len(one_pass_ws),
                        "working_set_bytes": sum(m["size"] for m in one_pass_ws),
                        "working_set": one_pass_ws,
                        "bounded_retention_paths": one_pass_ret,
                        "bounded_retention_bytes": sum(m["size"] for m in one_pass_ret),
                    },
                    "repeated_small_lookup": {
                        "working_set_count": len(small_ws),
                        "working_set_bytes": sum(m["size"] for m in small_ws),
                        "working_set": small_ws,
                        "bounded_retention_paths": small_ws,
                        "bounded_retention_bytes": sum(m["size"] for m in small_ws),
                    },
                    "mixed_size_sequence": {
                        "working_set_count": len(mixed_ws),
                        "working_set_bytes": sum(m["size"] for m in mixed_ws),
                        "oversized_member_count": oversized,
                        "working_set": mixed_ws,
                        "bounded_retention_paths": mixed_ret,
                        "bounded_retention_bytes": sum(m["size"] for m in mixed_ret),
                    },
                },
            }
        )
    return {
        "schema": "sealr.crossover-map-inventory.v1",
        "bounds": {
            "retention_max_paths": CM.RETENTION_MAX_PATHS,
            "retention_max_member_bytes": CM.RETENTION_MAX_MEMBER_BYTES,
            "retention_max_total_bytes": CM.RETENTION_MAX_TOTAL_BYTES,
            "batch_max_members": CM.BATCH_MAX_MEMBERS,
            "batch_max_total_bytes": CM.BATCH_MAX_TOTAL_BYTES,
        },
        "wheels": wheels,
    }


def _valid_refusals() -> dict:
    ok = {"refused": True, "source_preserved": True, "destination_absent": True}
    return {
        arm: {label: dict(ok) for label in CM.REQUIRED_REFUSALS}
        for arm in CM.ARMS
    }


def _make_observation(
    wheel: dict,
    entry: dict,
    *,
    payload_seconds: float,
    admission_seconds: float = 0.20,
    peak_rss_bytes: int = 48 * 1024 * 1024,
) -> dict:
    project = entry["project"]
    workload = entry["workload"]
    arm = entry["arm"]
    wl = wheel["workloads"][workload]
    ret_paths = wl["bounded_retention_paths"] if arm == "bounded_retention" else []
    ret_bytes = wl["bounded_retention_bytes"] if arm == "bounded_retention" else 0
    max_ret_member = max((p["size"] for p in ret_paths), default=0)
    phases = {
        "worker_setup_seconds": 0.004,
        "source_hashing_seconds": 0.010 * (wheel["source_bytes"] / (1024 * 1024)),
        "admission_seconds": admission_seconds,
        "evidence_verification_seconds": 0.030,
        "plan_validation_seconds": 0.015,
        "payload_work_seconds": payload_seconds,
        "cleanup_seconds": 0.002,
    }
    elapsed = sum(phases.values()) + 0.005
    realization = _sha(f"{project}-realization") if workload == "one_pass_install" else None
    installed_tree = _sha(f"{project}-installed-tree") if workload == "one_pass_install" else None
    return {
        "schema": "sealr.crossover-map-case.v1",
        "run_index": entry["run_index"],
        "project": project,
        "workload": workload,
        "arm": arm,
        "reuse_count": entry["reuse_count"],
        "block": entry["block"],
        "warmup": entry["warmup"],
        "run_class": entry["run_class"],
        "position": entry["position"],
        "arm_order": entry["arm_order"],
        "retained_paths": len(ret_paths),
        "retained_bytes": ret_bytes,
        "max_retained_member_bytes": max_ret_member,
        "peak_rss_bytes": peak_rss_bytes,
        "admission_boundary": {
            "source_deleted_before_evaluation": True,
            "source_deleted_before_member_consumption": True,
            "independent_evidence_verified": True,
            "caller_source_preserved": True,
        },
        "identities": {
            "source_sha256": wheel["source_sha256"],
            "archive_tree_sha256": _sha(f"{project}-tree"),
            "artifact_sha256": wheel["expected_artifact_sha256"],
            "install_plan_sha256": _sha(f"{project}-plan"),
            "canonical_view_sha256": _sha(f"{project}-view"),
            "canonical_receipt_sha256": _sha(f"{project}-receipt"),
            "realization_sha256": realization,
        },
        "member_parity_ok": True,
        "member_hashes_sha256": _sha(f"{project}-{workload}-{entry['reuse_count']}-{entry['block']}"),
        "installed_tree_sha256": installed_tree,
        "phases": phases,
        "elapsed_seconds": elapsed,
    }


def _generate_physical_observations(
    inventory: dict,
    schedule: list[dict],
    *,
    retention_rss_extra_bytes: int = 8 * 1024 * 1024,
) -> list[dict]:
    """Generate clean physical-model observations where bounded_retention crosses over."""
    wheels = {w["project"]: w for w in inventory["wheels"]}
    observations = []
    for entry in schedule:
        wheel = wheels[entry["project"]]
        wl = wheel["workloads"][entry["workload"]]
        arm = entry["arm"]
        k = entry["reuse_count"]
        block = entry["block"]
        ws_count = wl["working_set_count"]
        ws_mb = wl["working_set_bytes"] / (1024.0 * 1024.0)
        ret_count = len(wl["bounded_retention_paths"]) if arm == "bounded_retention" else 0
        ret_mb = wl["bounded_retention_bytes"] / (1024.0 * 1024.0) if arm == "bounded_retention" else 0.0
        unret_count = max(0, ws_count - ret_count)
        unret_mb = max(0.0, ws_mb - ret_mb)

        # Tiny deterministic block jitter (< 1%) so paired intervals are realistic.
        jitter = 1.0 + ((block % 3) - 1) * 0.005
        warmup_factor = 1.25 if entry["warmup"] else 1.0
        wheel_mb = wheel["source_bytes"] / (1024.0 * 1024.0)

        if arm == "individual_reads":
            admission = (0.18 + 0.03 * wheel_mb) * warmup_factor
            payload = k * (0.045 * ws_count + 0.015 * ws_mb) * jitter
            rss = 40 * 1024 * 1024 + wheel["source_bytes"] * 2
        elif arm == "supported_batch":
            batches = math.ceil(ws_count / CM.BATCH_MAX_MEMBERS)
            admission = (0.18 + 0.03 * wheel_mb) * warmup_factor
            payload = k * (0.055 * batches + 0.020 * ws_mb) * jitter
            rss = 44 * 1024 * 1024 + wheel["source_bytes"] * 2
        else:
            unret_batches = math.ceil(unret_count / CM.BATCH_MAX_MEMBERS) if unret_count else 0
            # Retention pays an admission overhead (so at k=1 on small lookups,
            # supported_batch wins; by k>=4 bounded_retention decisively wins!).
            admission = (0.31 + 0.03 * wheel_mb + 0.02 * ret_mb) * warmup_factor
            payload = k * (0.0002 * ret_count + 0.055 * unret_batches + 0.020 * unret_mb) * jitter
            rss = 44 * 1024 * 1024 + wheel["source_bytes"] * 2 + retention_rss_extra_bytes

        if entry["workload"] == "one_pass_install":
            payload += 0.05 * (ws_count / 100.0)

        observations.append(
            _make_observation(
                wheel,
                entry,
                payload_seconds=payload,
                admission_seconds=admission,
                peak_rss_bytes=rss,
            )
        )
    return observations


class ScheduleTests(unittest.TestCase):
    def test_deterministic_randomized_blocks_and_balanced_arm_first_alternation(self):
        inv = _synthetic_inventory()
        sched_a = CM.build_schedule(inv, measured_blocks=6, warmup_blocks=1, seed=20261229)
        sched_b = CM.build_schedule(inv, measured_blocks=6, warmup_blocks=1, seed=20261229)
        sched_c = CM.build_schedule(inv, measured_blocks=6, warmup_blocks=1, seed=99)
        self.assertEqual(sched_a, sched_b)
        self.assertNotEqual(sched_a, sched_c)

        # Exact run_index ordering preserved.
        self.assertEqual([e["run_index"] for e in sched_a], list(range(len(sched_a))))

        # Group by (project, workload, reuse_count) and verify invariants.
        cells: dict[tuple[str, str, int], list[dict]] = {}
        for entry in sched_a:
            cells.setdefault((entry["project"], entry["workload"], entry["reuse_count"]), []).append(entry)

        # 3 wheels * (1 + 5 + 4) reuse cells = 30 cells.
        self.assertEqual(len(cells), 30)
        for cell, entries in cells.items():
            warmups = [e for e in entries if e["warmup"]]
            measured = [e for e in entries if not e["warmup"]]
            self.assertEqual(len(warmups), 3)
            self.assertEqual(len(measured), 18)
            self.assertTrue(all(e["run_class"] == "first_run" for e in warmups))
            self.assertTrue(all(e["run_class"] == "measured" for e in measured))

            # Within each block, all arms get identical member_order and cover all 3 arms.
            for block in range(7):
                blk = [e for e in entries if e["block"] == block]
                self.assertEqual(len(blk), 3)
                self.assertEqual({e["arm"] for e in blk}, set(CM.ARMS))
                self.assertEqual(blk[0]["member_order"], blk[1]["member_order"])
                self.assertEqual(blk[1]["member_order"], blk[2]["member_order"])
                self.assertEqual([e["arm"] for e in blk], blk[0]["arm_order"])

            # Balanced first-position counts (2 each across 6 measured blocks) and strict alternation.
            firsts = [e["arm"] for e in measured if e["position"] == 0]
            self.assertEqual(len(firsts), 6)
            for arm in CM.ARMS:
                self.assertEqual(firsts.count(arm), 2, f"unbalanced first-arm count in {cell}")
            for i in range(1, len(firsts)):
                self.assertNotEqual(firsts[i], firsts[i - 1], f"repeated first arm in {cell}")


class GateAndDisqualificationTests(unittest.TestCase):
    def setUp(self):
        self.inv = _synthetic_inventory()
        self.sched = CM.build_schedule(
            self.inv,
            projects=("deepr",),
            workloads=("one_pass_install", "repeated_small_lookup"),
            reuse_counts={"one_pass_install": (1,), "repeated_small_lookup": (4,)},
            measured_blocks=6,
            warmup_blocks=1,
            seed=7,
        )
        self.obs = _generate_physical_observations(self.inv, self.sched)
        self.refusals = _valid_refusals()

    def test_valid_observations_pass_gates_and_separate_first_run_phases(self):
        result = CM.compute_crossover_map(
            self.obs,
            memory_budgets_bytes=(256 * 1024 * 1024,),
            refusals_by_arm=self.refusals,
        )
        entries = result["memory_budgets"][0]["entries"]
        small_entry = next(e for e in entries if e["workload"] == "repeated_small_lookup")
        row = small_entry["by_reuse_count"][0]
        self.assertEqual(row["disqualified_arms"], [])
        self.assertEqual(row["winner"], "bounded_retention")
        ret_summary = row["arms"]["bounded_retention"]
        self.assertEqual(ret_summary["warmup_samples"], 1)
        self.assertEqual(ret_summary["measured_samples"], 6)
        self.assertGreater(
            ret_summary["first_run_phase_medians_seconds"]["admission_seconds"],
            ret_summary["phase_medians_seconds"]["admission_seconds"],
        )

    def test_wrong_install_disqualifies_even_fastest_arm(self):
        obs = copy.deepcopy(self.obs)
        # Corrupt realization_sha256 and installed_tree_sha256 on supported_batch (fastest on one_pass_install).
        for row in obs:
            if row["workload"] == "one_pass_install" and row["arm"] == "supported_batch":
                row["identities"]["realization_sha256"] = "0" * 64
                row["installed_tree_sha256"] = "0" * 64
        result = CM.compute_crossover_map(
            obs,
            memory_budgets_bytes=(256 * 1024 * 1024,),
            refusals_by_arm=self.refusals,
        )
        install_entry = next(
            e for e in result["memory_budgets"][0]["entries"] if e["workload"] == "one_pass_install"
        )
        cell = install_entry["by_reuse_count"][0]
        self.assertIn("supported_batch", cell["disqualified_arms"])
        self.assertTrue(cell["arms"]["supported_batch"]["disqualified"])
        self.assertNotEqual(cell["winner"], "supported_batch")

    def test_member_hash_mismatch_disqualifies_arm(self):
        obs = copy.deepcopy(self.obs)
        for row in obs:
            if row["workload"] == "repeated_small_lookup" and row["arm"] == "bounded_retention" and row["block"] == 2:
                row["member_hashes_sha256"] = "f" * 64
        result = CM.compute_crossover_map(
            obs,
            memory_budgets_bytes=(256 * 1024 * 1024,),
            refusals_by_arm=self.refusals,
        )
        small_entry = next(
            e for e in result["memory_budgets"][0]["entries"] if e["workload"] == "repeated_small_lookup"
        )
        cell = small_entry["by_reuse_count"][0]
        self.assertIn("bounded_retention", cell["disqualified_arms"])
        self.assertNotEqual(cell["winner"], "bounded_retention")
        self.assertEqual(cell["winner"], "supported_batch")

    def test_missed_native_manifest_refusal_disqualifies_arm(self):
        refusals = copy.deepcopy(self.refusals)
        refusals["bounded_retention"]["worker-abi"]["refused"] = False
        result = CM.compute_crossover_map(
            self.obs,
            memory_budgets_bytes=(256 * 1024 * 1024,),
            refusals_by_arm=refusals,
        )
        small_entry = next(
            e for e in result["memory_budgets"][0]["entries"] if e["workload"] == "repeated_small_lookup"
        )
        cell = small_entry["by_reuse_count"][0]
        self.assertIn("bounded_retention", cell["disqualified_arms"])
        self.assertTrue(
            any("missed_native_manifest_refusal" in r for r in cell["arms"]["bounded_retention"]["disqualification_reasons"])
        )
        self.assertNotEqual(cell["winner"], "bounded_retention")

    def test_admission_boundary_and_retention_cap_and_nonfinite_timing_disqualify(self):
        # 1. Admission boundary violation.
        obs1 = copy.deepcopy(self.obs)
        obs1[0]["admission_boundary"]["source_deleted_before_evaluation"] = False
        g1 = CM.evaluate_arm_gates(obs1, refusals_by_arm=self.refusals)
        k1 = (obs1[0]["project"], obs1[0]["workload"], obs1[0]["reuse_count"], obs1[0]["arm"])
        self.assertTrue(g1[k1]["disqualified"])

        # 2. Retention bound breach (> 64 paths / > 1 MiB / > 256 KiB member).
        obs2 = copy.deepcopy(self.obs)
        ret_row = next(r for r in obs2 if r["arm"] == "bounded_retention")
        ret_row["retained_paths"] = 65
        ret_row["retained_bytes"] = CM.RETENTION_MAX_TOTAL_BYTES + 1
        ret_row["max_retained_member_bytes"] = CM.RETENTION_MAX_MEMBER_BYTES + 1
        g2 = CM.evaluate_arm_gates(obs2, refusals_by_arm=self.refusals)
        k2 = (ret_row["project"], ret_row["workload"], ret_row["reuse_count"], ret_row["arm"])
        self.assertTrue(g2[k2]["disqualified"])
        self.assertGreaterEqual(len(g2[k2]["disqualification_reasons"]), 3)

        # 3. Non-finite timing disqualifies cleanly.
        obs3 = copy.deepcopy(self.obs)
        obs3[0]["phases"]["payload_work_seconds"] = math.nan
        g3 = CM.evaluate_arm_gates(obs3, refusals_by_arm=self.refusals)
        self.assertTrue(g3[k1]["disqualified"])

    def test_memory_budget_cap_disqualifies_over_budget_arm(self):
        # Tight budget: 54 MiB excludes bounded_retention (~60 MiB) while keeping supported_batch (~52 MiB).
        tight = 54 * 1024 * 1024
        loose = 128 * 1024 * 1024
        result = CM.compute_crossover_map(
            self.obs,
            memory_budgets_bytes=(tight, loose),
            refusals_by_arm=self.refusals,
        )
        tight_entry = next(
            e for e in result["memory_budgets"][0]["entries"] if e["workload"] == "repeated_small_lookup"
        )
        loose_entry = next(
            e for e in result["memory_budgets"][1]["entries"] if e["workload"] == "repeated_small_lookup"
        )
        self.assertIn("bounded_retention", tight_entry["by_reuse_count"][0]["disqualified_arms"])
        self.assertEqual(tight_entry["by_reuse_count"][0]["winner"], "supported_batch")
        self.assertIsNone(tight_entry["crossover_reuse_count"])
        self.assertEqual(loose_entry["by_reuse_count"][0]["winner"], "bounded_retention")

    def test_all_arms_disqualified_returns_disqualified_winner(self):
        bad_refusals = copy.deepcopy(self.refusals)
        for arm in CM.ARMS:
            bad_refusals[arm]["worker-version"]["refused"] = False
        result = CM.compute_crossover_map(
            self.obs,
            memory_budgets_bytes=(256 * 1024 * 1024,),
            refusals_by_arm=bad_refusals,
        )
        small_entry = next(
            e for e in result["memory_budgets"][0]["entries"] if e["workload"] == "repeated_small_lookup"
        )
        cell = small_entry["by_reuse_count"][0]
        self.assertEqual(cell["winner"], "disqualified")
        self.assertEqual(cell["eligible_arms"], [])
        self.assertEqual(set(cell["disqualified_arms"]), set(CM.ARMS))


class CrossoverAndUndecidedTests(unittest.TestCase):
    def test_crossover_reuse_count_detection_across_k(self):
        inv = _synthetic_inventory()
        sched = CM.build_schedule(
            inv,
            projects=("deepr",),
            workloads=("repeated_small_lookup",),
            reuse_counts={"repeated_small_lookup": (1, 2, 4, 8, 16)},
            measured_blocks=6,
            warmup_blocks=1,
            seed=11,
        )
        obs = _generate_physical_observations(inv, sched)
        result = CM.compute_crossover_map(
            obs,
            memory_budgets_bytes=(256 * 1024 * 1024,),
            refusals_by_arm=_valid_refusals(),
        )
        entry = result["memory_budgets"][0]["entries"][0]
        # At k=1 supported_batch wins (no retention admission penalty);
        # at k=4,8,16 bounded_retention decisively wins.
        winners_by_k = {row["reuse_count"]: row["winner"] for row in entry["by_reuse_count"]}
        self.assertEqual(winners_by_k[1], "supported_batch")
        self.assertEqual(winners_by_k[4], "bounded_retention")
        self.assertEqual(winners_by_k[8], "bounded_retention")
        self.assertEqual(winners_by_k[16], "bounded_retention")
        self.assertEqual(entry["crossover_reuse_count"], 4)
        self.assertEqual(entry["crossover_status"], "crossover_observed")
        self.assertTrue(entry["crossover_monotonic"])

    def test_ties_and_noisy_overlapping_intervals_labeled_undecided(self):
        inv = _synthetic_inventory()
        wheel = inv["wheels"][0]
        sched = CM.build_schedule(
            inv,
            projects=("deepr",),
            workloads=("repeated_small_lookup",),
            reuse_counts={"repeated_small_lookup": (2,)},
            measured_blocks=6,
            warmup_blocks=1,
            seed=19,
        )
        # Case A: Practical tie within tie_tolerance (1% gap < 3%).
        tie_obs = []
        for entry in sched:
            if entry["arm"] == "individual_reads":
                payload = 0.80
            elif entry["arm"] == "supported_batch":
                payload = 0.200
            else:
                payload = 0.197  # < 3% difference in total time
            tie_obs.append(_make_observation(wheel, entry, payload_seconds=payload))
        tie_map = CM.compute_crossover_map(
            tie_obs,
            memory_budgets_bytes=(256 * 1024 * 1024,),
            refusals_by_arm=_valid_refusals(),
            tie_tolerance=0.03,
        )
        tie_cell = tie_map["memory_budgets"][0]["entries"][0]["by_reuse_count"][0]
        self.assertEqual(tie_cell["winner"], "undecided")
        self.assertEqual(tie_map["memory_budgets"][0]["entries"][0]["crossover_status"], "undecided")

        # Case B: Noisy overlapping paired intervals (alternating wins across blocks).
        noisy_obs = []
        for entry in sched:
            blk = entry["block"]
            if entry["arm"] == "individual_reads":
                payload = 0.90
            elif entry["arm"] == "supported_batch":
                payload = 0.20 if blk % 2 == 0 else 0.45
            else:
                payload = 0.35 if blk % 2 == 0 else 0.15
            noisy_obs.append(_make_observation(wheel, entry, payload_seconds=payload))
        noisy_map = CM.compute_crossover_map(
            noisy_obs,
            memory_budgets_bytes=(256 * 1024 * 1024,),
            refusals_by_arm=_valid_refusals(),
        )
        noisy_cell = noisy_map["memory_budgets"][0]["entries"][0]["by_reuse_count"][0]
        self.assertEqual(noisy_cell["winner"], "undecided")
        self.assertIn("paired_interval_crosses_parity", noisy_cell["retention_vs_batch"]["reason"])

        # Case C: Single measured block (< 2 pairs) is always undecided.
        one_block_sched = CM.build_schedule(
            inv,
            projects=("deepr",),
            workloads=("repeated_small_lookup",),
            reuse_counts={"repeated_small_lookup": (4,)},
            measured_blocks=1,
            warmup_blocks=1,
            seed=23,
        )
        one_block_obs = _generate_physical_observations(inv, one_block_sched)
        one_map = CM.compute_crossover_map(
            one_block_obs,
            memory_budgets_bytes=(256 * 1024 * 1024,),
            refusals_by_arm=_valid_refusals(),
        )
        self.assertEqual(
            one_map["memory_budgets"][0]["entries"][0]["by_reuse_count"][0]["winner"],
            "undecided",
        )


class LeaveOneWheelOutAndRoundtripTests(unittest.TestCase):
    def setUp(self):
        self.inv = _synthetic_inventory()
        self.sched = CM.build_schedule(self.inv, measured_blocks=6, warmup_blocks=1, seed=20261229)
        self.obs = _generate_physical_observations(self.inv, self.sched)
        self.refusals = _valid_refusals()

    def test_lowo_three_wheel_rotation_meets_short_pilot_exit_criterion(self):
        lowo = CM.evaluate_leave_one_wheel_out(
            self.inv,
            self.obs,
            memory_budget_bytes=256 * 1024 * 1024,
            refusals_by_arm=self.refusals,
        )
        self.assertEqual(lowo["schema"], "sealr.crossover-map-lowo.v1")
        self.assertEqual(
            [f["held_out_project"] for f in lowo["folds"]],
            ["deepr", "primr", "recon"],
        )
        for fold in lowo["folds"]:
            self.assertEqual(len(fold["train_projects"]), 2)
            self.assertNotIn(fold["held_out_project"], fold["train_projects"])
            self.assertLessEqual(fold["pilot_cost_ratio"], 0.10)
            self.assertEqual(fold["counts"]["disqualifications"], 0)
            self.assertEqual(fold["counts"]["misses"], 0)
            self.assertGreater(fold["counts"]["hits"], 0)
            self.assertTrue(fold["exit_criterion_met"])
        self.assertTrue(lowo["exit_criterion"]["exit_criterion_met"])
        self.assertTrue(lowo["exit_criterion"]["cost_gate_passed"])
        self.assertTrue(lowo["exit_criterion"]["accuracy_gate_passed"])
        self.assertGreater(lowo["totals"]["hits"], 0)
        self.assertEqual(lowo["totals"]["misses"], 0)
        self.assertEqual(lowo["totals"]["disqualifications"], 0)

    def test_lowo_fails_cost_gate_when_pilot_exceeds_one_tenth_cost(self):
        # Pass half of the full observations as the "pilot" -> cost_ratio ~ 0.50 > 0.10.
        expensive_pilot = [row for row in self.obs if row["block"] in (1, 2, 3)]
        lowo = CM.evaluate_leave_one_wheel_out(
            self.inv,
            self.obs,
            memory_budget_bytes=256 * 1024 * 1024,
            refusals_by_arm=self.refusals,
            pilot_observations=expensive_pilot,
        )
        self.assertFalse(lowo["exit_criterion"]["cost_gate_passed"])
        self.assertFalse(lowo["exit_criterion"]["exit_criterion_met"])

    def test_lowo_reports_misses_and_disqualifications_honestly(self):
        # Case 1: Inject a regime inversion on held-out 'recon' at k=16 so predictor misses (>10% slower).
        obs_miss = copy.deepcopy(self.obs)
        for row in obs_miss:
            if (
                row["project"] == "recon"
                and row["workload"] == "repeated_small_lookup"
                and row["reuse_count"] == 16
                and row["arm"] == "bounded_retention"
            ):
                row["phases"]["payload_work_seconds"] = 5.0
                row["elapsed_seconds"] = 5.5
        lowo_miss = CM.evaluate_leave_one_wheel_out(
            self.inv,
            obs_miss,
            memory_budget_bytes=256 * 1024 * 1024,
            refusals_by_arm=self.refusals,
        )
        recon_fold = next(f for f in lowo_miss["folds"] if f["held_out_project"] == "recon")
        self.assertGreater(recon_fold["counts"]["misses"], 0)
        self.assertFalse(recon_fold["exit_criterion_met"])
        self.assertFalse(lowo_miss["exit_criterion"]["exit_criterion_met"])

        # Case 2: Late-k parity failure on bounded_retention not visible in k=1 pilot -> disqualification.
        obs_disq = copy.deepcopy(self.obs)
        for row in obs_disq:
            if (
                row["project"] == "deepr"
                and row["workload"] == "repeated_small_lookup"
                and row["reuse_count"] == 8
                and row["arm"] == "bounded_retention"
            ):
                row["member_parity_ok"] = False
        lowo_disq = CM.evaluate_leave_one_wheel_out(
            self.inv,
            obs_disq,
            memory_budget_bytes=256 * 1024 * 1024,
            refusals_by_arm=self.refusals,
        )
        deepr_fold = next(f for f in lowo_disq["folds"] if f["held_out_project"] == "deepr")
        self.assertGreater(deepr_fold["counts"]["disqualifications"], 0)
        self.assertFalse(deepr_fold["exit_criterion_met"])
        self.assertFalse(lowo_disq["exit_criterion"]["exit_criterion_met"])

    def test_lowo_reports_abstentions_on_ambiguous_predictions(self):
        # Construct observations where supported_batch and bounded_retention are within 1%
        # across all 3 wheels so the predictor abstains ('undecided') rather than guessing.
        wheels = {w["project"]: w for w in self.inv["wheels"]}
        tied_obs = []
        for entry in self.sched:
            wheel = wheels[entry["project"]]
            k = entry["reuse_count"]
            if entry["arm"] == "individual_reads":
                payload = 0.50 * k
            elif entry["arm"] == "supported_batch":
                payload = 0.20 * k
            else:
                payload = 0.201 * k
            tied_obs.append(_make_observation(wheel, entry, payload_seconds=payload))
        lowo = CM.evaluate_leave_one_wheel_out(
            self.inv,
            tied_obs,
            memory_budget_bytes=256 * 1024 * 1024,
            refusals_by_arm=self.refusals,
        )
        self.assertGreater(lowo["totals"]["abstentions"], 0)
        self.assertGreater(lowo["totals"]["abstentions_on_undecided"], 0)
        self.assertEqual(lowo["totals"]["misses"], 0)
        self.assertEqual(lowo["totals"]["disqualifications"], 0)

    def test_verify_inventory_rejects_retention_or_pin_drift(self):
        artifacts_doc = json.loads((ROOT / "artifacts.json").read_bytes())
        retention_pins = json.loads((ROOT / "experiments/retention/path-pins.json").read_bytes())
        inv = copy.deepcopy(self.inv)
        # Align synthetic inventory digests with pinned repo contracts to verify acceptance,
        # then mutate to confirm fail-closed rejection.
        pins_by_proj = {item["project"]: item for item in retention_pins["artifacts"]}
        arts_by_proj = {item["project"]: item for item in artifacts_doc["artifacts"]}
        for wheel in inv["wheels"]:
            p = wheel["project"]
            wheel["source_sha256"] = arts_by_proj[p]["sha256"]
            wheel["source_bytes"] = arts_by_proj[p]["bytes"]
            wheel["inventory_sha256"] = pins_by_proj[p]["inventory_sha256"]
        RUN.verify_inventory(inv, artifacts_doc, retention_pins)

        bad_bounds = copy.deepcopy(inv)
        bad_bounds["bounds"]["retention_max_paths"] = 128
        with self.assertRaises(RuntimeError):
            RUN.verify_inventory(bad_bounds, artifacts_doc, retention_pins)

        bad_cap = copy.deepcopy(inv)
        bad_cap["wheels"][0]["workloads"]["repeated_small_lookup"]["bounded_retention_paths"][0][
            "size"
        ] = (CM.RETENTION_MAX_MEMBER_BYTES + 1)
        with self.assertRaises(RuntimeError):
            RUN.verify_inventory(bad_cap, artifacts_doc, retention_pins)

    def test_report_json_roundtrip_and_cli_analyze(self):
        report = {
            "schema": "sealr.crossover-map-experiment.v1",
            "complete": True,
            "memory_budgets_bytes": [64 * 1024 * 1024, 256 * 1024 * 1024],
            "lowo_memory_budget_bytes": 256 * 1024 * 1024,
            "metric": "total_phase_seconds",
            "tie_tolerance": CM.DEFAULT_TIE_TOLERANCE,
            "inventory": self.inv,
            "schedule": self.sched,
            "refusals_by_arm": self.refusals,
            "observations": self.obs,
        }
        with tempfile.TemporaryDirectory(prefix="sealr-cm-roundtrip-") as tmp:
            report_path = Path(tmp) / "report.json"
            out_path = Path(tmp) / "analysis.json"
            report_path.write_bytes(RUN.encoded(report))
            result = subprocess.run(
                [
                    sys.executable,
                    str(HERE / "run.py"),
                    "analyze",
                    "--report",
                    str(report_path),
                    "--output",
                    str(out_path),
                ],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            parsed = json.loads(out_path.read_bytes())
            self.assertEqual(parsed["schema"], "sealr.crossover-map-roundtrip.v1")
            self.assertEqual(len(parsed["crossover_map"]["memory_budgets"]), 2)
            self.assertTrue(parsed["leave_one_wheel_out"]["exit_criterion"]["exit_criterion_met"])

            # Invalid schema is rejected cleanly.
            bad_report = dict(report, schema="wrong.schema.v0")
            with self.assertRaises(ValueError):
                RUN.validate_report_roundtrip(bad_report)


@unittest.skipUnless(platform.system() == "Linux", "Linux child supervision")
class ProcessBoundsTests(unittest.TestCase):
    def setUp(self):
        self.assertEqual(ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0), 0)

    def run_python(self, code: str, seconds: float = 3.0):
        return RUN.run_child([sys.executable, "-c", code], time.monotonic() + 10, case_seconds=seconds)

    def test_valid_child_and_expected_refusal_are_reaped(self):
        report, _ = self.run_python("print('{\"ok\":true}')")
        self.assertEqual(report, {"ok": True})
        self.assertEqual(RUN.children(), [])

        refusal, _ = RUN.run_child(
            [sys.executable, "-c", "import sys; sys.stderr.write('worker manifest mismatch'); sys.exit(1)"],
            time.monotonic() + 10,
            case_seconds=3.0,
            expected_failure="worker manifest mismatch",
        )
        self.assertTrue(refusal["refused"])
        self.assertEqual(RUN.children(), [])

    def test_deadline_terminates_descendants(self):
        with self.assertRaisesRegex(RuntimeError, "deadline"):
            self.run_python("import os,time; os.fork(); time.sleep(10)", seconds=0.1)
        self.assertEqual(RUN.children(), [])


if __name__ == "__main__":
    unittest.main()
