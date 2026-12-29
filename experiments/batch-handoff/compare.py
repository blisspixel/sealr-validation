"""Alternating-order paired batch-handoff comparison scheduler and fail-closed analyzer (#13)."""

from __future__ import annotations

import argparse
import json
import statistics
import subprocess
import sys
from pathlib import Path
from typing import Any

ARMS = ("per_member", "batch_read")
RETENTION_MODES = ("unretained", "retained")
ORIGIN_MODES = ("inspect", "materialize")
REQUIRED_REFUSALS = ("worker-version", "worker-target", "worker-abi")
RETENTION_MAX_PATHS = 64
RETENTION_MAX_TOTAL_BYTES = 1024 * 1024
DEFAULT_TIE_TOLERANCE = 0.03


def build_schedule(
    projects: list[str] | tuple[str, ...] = ("deepr", "primr", "recon"),
    measured_blocks: int = 4,
    include_warmup: bool = True,
) -> list[dict[str, Any]]:
    """Build a deterministic alternating-order paired schedule across all strata.

    Each (project, origin, retention) stratum runs an optional warmup block (block 0)
    followed by `measured_blocks` alternating paired blocks ([per_member, batch_read]
    then [batch_read, per_member]) to control cache/thermal order effects.
    """
    if measured_blocks < 1:
        raise ValueError("measured_blocks must be >= 1")
    schedule: list[dict[str, Any]] = []
    run_index = 0
    start_block = 0 if include_warmup else 1
    for project in projects:
        for origin in ORIGIN_MODES:
            for retention in RETENTION_MODES:
                for block in range(start_block, measured_blocks + 1):
                    run_class = "warmup" if block == 0 else "measured"
                    arm_order = list(ARMS) if (block % 2 == 1) else list(reversed(ARMS))
                    for pos, arm in enumerate(arm_order):
                        schedule.append(
                            {
                                "run_index": run_index,
                                "project": project,
                                "origin": origin,
                                "retention": retention,
                                "block": block,
                                "run_class": run_class,
                                "position_in_block": pos,
                                "arm_order": arm_order,
                                "arm": arm,
                            }
                        )
                        run_index += 1
    return schedule


def _iqr_stats(values: list[float]) -> dict[str, float]:
    ordered = sorted(values)
    n = len(ordered)
    median = statistics.median(ordered)
    q25 = ordered[n // 4]
    q75 = ordered[(3 * n) // 4] if n > 1 else ordered[0]
    return {
        "min": ordered[0],
        "q25": q25,
        "median": median,
        "q75": q75,
        "max": ordered[-1],
        "iqr": q75 - q25,
    }


def _check_assurance(
    records: list[dict[str, Any]],
    refusals: list[dict[str, Any]],
) -> list[str]:
    """Enforce #13's assurance contract: a faster checker that loses assurance fails."""
    failures: list[str] = []

    refused_kinds = {
        r.get("kind") for r in refusals if r.get("refused") is True and r.get("input_preserved") is True and r.get("dest_created") is False
    }
    for required in REQUIRED_REFUSALS:
        if required not in refused_kinds:
            failures.append(f"missing or unverified refusal fixture: {required}")

    by_project: dict[str, list[dict[str, Any]]] = {}
    for rec in records:
        project = rec["project"]
        by_project.setdefault(project, []).append(rec)

        if rec.get("wheel_deleted_before_install") is not True:
            failures.append(
                f"{project}/{rec['arm']}/{rec['retention']}/{rec['origin']}: wheel not deleted before install"
            )
        if int(rec.get("post_boundary_wheel_opens", 0)) != 0:
            failures.append(
                f"{project}/{rec['arm']}/{rec['retention']}/{rec['origin']}: wheel opened after deletion boundary"
            )
        if rec.get("audit_passed") is not True:
            failures.append(
                f"{project}/{rec['arm']}/{rec['retention']}/{rec['origin']}: final output audit failed"
            )
        if int(rec.get("surviving_children", 0)) != 0:
            failures.append(
                f"{project}/{rec['arm']}/{rec['retention']}/{rec['origin']}: surviving child process detected"
            )

        counts = rec.get("counts", {})
        req_paths = int(counts.get("retained_paths_requested", 0))
        ret_bytes = int(counts.get("retained_bytes", 0))
        if rec["retention"] == "unretained" and (req_paths != 0 or ret_bytes != 0):
            failures.append(f"{project}/{rec['arm']}: unretained arm reported non-zero retention")
        if req_paths > RETENTION_MAX_PATHS or ret_bytes > RETENTION_MAX_TOTAL_BYTES:
            failures.append(f"{project}/{rec['arm']}: retention exceeded public cap")

    # Cross-origin, cross-retention, and cross-arm identity parity per project
    identity_fields = (
        "source_sha256",
        "archive_tree_sha256",
        "artifact_sha256",
        "install_plan_sha256",
        "member_inventory_sha256",
    )
    for project, proj_records in by_project.items():
        base_id = proj_records[0]["identities"]
        base_realization = base_id.get("realization_sha256")
        for rec in proj_records[1:]:
            cur_id = rec["identities"]
            for field in identity_fields:
                if cur_id.get(field) != base_id.get(field):
                    failures.append(
                        f"{project}: {field} diverged on {rec['arm']}/{rec['retention']}/{rec['origin']}"
                    )
            if base_realization is not None and cur_id.get("realization_sha256") != base_realization:
                failures.append(
                    f"{project}: realization_sha256 diverged on {rec['arm']}/{rec['retention']}/{rec['origin']}"
                )
    return failures


def evaluate_report(
    report: dict[str, Any],
    tie_tolerance: float = DEFAULT_TIE_TOLERANCE,
) -> dict[str, Any]:
    """Evaluate paired alternating-order batch-handoff report with fail-closed assurance gates."""
    records: list[dict[str, Any]] = report.get("records", [])
    refusals: list[dict[str, Any]] = report.get("refusals", [])
    failures = _check_assurance(records, refusals)

    # Group measured blocks by (project, origin, retention)
    strata: dict[tuple[str, str, str], dict[int, dict[str, dict[str, Any]]]] = {}
    for rec in records:
        if rec.get("run_class", "measured") != "measured":
            continue
        key = (rec["project"], rec["origin"], rec["retention"])
        block = int(rec.get("block", 1))
        strata.setdefault(key, {}).setdefault(block, {})[rec["arm"]] = rec

    summaries: list[dict[str, Any]] = []
    for (project, origin, retention), blocks_map in sorted(strata.items()):
        complete_blocks = [
            pair for _, pair in sorted(blocks_map.items()) if "per_member" in pair and "batch_read" in pair
        ]
        if not complete_blocks:
            continue
        pm_totals = [float(p["per_member"]["timings"]["total_seconds"]) for p in complete_blocks]
        br_totals = [float(p["batch_read"]["timings"]["total_seconds"]) for p in complete_blocks]
        pm_stage = [float(p["per_member"]["timings"]["staging_seconds"]) for p in complete_blocks]
        br_stage = [float(p["batch_read"]["timings"]["staging_seconds"]) for p in complete_blocks]
        ratios = [pm / br for pm, br in zip(pm_totals, br_totals) if br > 0.0]

        pm_stats = _iqr_stats(pm_totals)
        br_stats = _iqr_stats(br_totals)
        ratio_stats = _iqr_stats(ratios) if ratios else {"min": 1.0, "median": 1.0, "max": 1.0, "q25": 1.0, "q75": 1.0, "iqr": 0.0}

        if failures:
            verdict = "failed_assurance"
        elif len(complete_blocks) < 2:
            verdict = "undecided"
        else:
            rel_diff = abs(pm_stats["median"] - br_stats["median"]) / max(pm_stats["median"], 1e-9)
            if rel_diff < tie_tolerance:
                verdict = "undecided"
            elif br_stats["q75"] < pm_stats["q25"] and ratio_stats["min"] > 1.0:
                verdict = "batch_read_faster"
            elif pm_stats["q75"] < br_stats["q25"] and ratio_stats["max"] < 1.0:
                verdict = "per_member_faster"
            else:
                verdict = "undecided"

        summaries.append(
            {
                "project": project,
                "origin": origin,
                "retention": retention,
                "measured_blocks": len(complete_blocks),
                "per_member_total_seconds": pm_stats,
                "batch_read_total_seconds": br_stats,
                "per_member_staging_median_seconds": statistics.median(pm_stage),
                "batch_read_staging_median_seconds": statistics.median(br_stage),
                "paired_speedup_ratio": ratio_stats,
                "verdict": verdict,
            }
        )

    return {
        "schema": "sealr.batch-handoff-analysis.v1",
        "assurance_passed": len(failures) == 0,
        "assurance_failures": failures,
        "overall_verdict": "failed_assurance" if failures else "verified",
        "strata": summaries,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    plan_cmd = sub.add_parser("plan", help="Emit alternating-order comparison schedule JSON")
    plan_cmd.add_argument("--blocks", type=int, default=4)
    plan_cmd.add_argument("--output", type=Path, required=True)

    analyze_cmd = sub.add_parser("analyze", help="Analyze a paired batch-handoff report")
    analyze_cmd.add_argument("--report", type=Path, required=True)

    port_cmd = sub.add_parser("portable-check", help="Run offline portable public-API parity check")
    port_cmd.add_argument("--binary", type=Path, required=True)
    port_cmd.add_argument("--project", default="all")

    args = parser.parse_args(argv)
    if args.command == "plan":
        sched = {
            "schema": "sealr.batch-handoff-schedule.v1",
            "measured_blocks": args.blocks,
            "runs": build_schedule(measured_blocks=args.blocks),
        }
        args.output.write_text(json.dumps(sched, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {len(sched['runs'])} scheduled runs to {args.output}")
        return 0
    if args.command == "analyze":
        report = json.loads(args.report.read_text(encoding="utf-8"))
        summary = evaluate_report(report)
        print(json.dumps(summary, indent=2))
        return 0 if summary["assurance_passed"] else 1
    if args.command == "portable-check":
        proc = subprocess.run(
            [str(args.binary), "portable-check", "--project", args.project],
            check=False,
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            print(proc.stderr, file=sys.stderr)
            return proc.returncode
        print(proc.stdout)
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
