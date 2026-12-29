"""Paired crossover-map scheduler, parity/refusal gates, selector, and predictor."""

from __future__ import annotations

import math
import random
import statistics
from typing import Any

PROJECTS = ("deepr", "primr", "recon")
WORKLOADS = ("one_pass_install", "repeated_small_lookup", "mixed_size_sequence")
ARMS = ("individual_reads", "supported_batch", "bounded_retention")
DEFAULT_REUSE_COUNTS = {
    "one_pass_install": (1,),
    "repeated_small_lookup": (1, 2, 4, 8, 16),
    "mixed_size_sequence": (1, 2, 4, 8),
}
REQUIRED_REFUSALS = ("worker-version", "worker-target", "worker-abi")
PHASE_FIELDS = (
    "worker_setup_seconds",
    "source_hashing_seconds",
    "admission_seconds",
    "evidence_verification_seconds",
    "plan_validation_seconds",
    "payload_work_seconds",
    "cleanup_seconds",
)
CORE_IDENTITIES = (
    "source_sha256",
    "archive_tree_sha256",
    "artifact_sha256",
    "install_plan_sha256",
    "canonical_view_sha256",
    "canonical_receipt_sha256",
)
RETENTION_MAX_PATHS = 64
RETENTION_MAX_MEMBER_BYTES = 256 * 1024
RETENTION_MAX_TOTAL_BYTES = 1024 * 1024
BATCH_MAX_MEMBERS = 64
BATCH_MAX_TOTAL_BYTES = 63 * 1024 * 1024
DEFAULT_SEED = 20261229
DEFAULT_TIE_TOLERANCE = 0.03
SHORT_PILOT_MAX_COST_RATIO = 0.10
SHORT_PILOT_MAX_SUBOPTIMALITY = 0.10


def _is_nonnegative_number(value: Any) -> bool:
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


def _is_nonnegative_int(value: Any) -> bool:
    return type(value) is int and value >= 0


def _quantile(sorted_values: list[float], p: float) -> float:
    """Linear-interpolated quantile over a nonempty sorted list."""
    if not sorted_values:
        raise ValueError("quantile requires at least one value")
    if len(sorted_values) == 1:
        return float(sorted_values[0])
    position = p * (len(sorted_values) - 1)
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return float(sorted_values[lower])
    weight = position - lower
    return float(sorted_values[lower] * (1.0 - weight) + sorted_values[upper] * weight)


def summarize_samples(values: list[float]) -> dict[str, Any]:
    """Return exact dispersion statistics (median, IQR, min, max) for samples."""
    if not values:
        raise ValueError("cannot summarize empty sample list")
    ordered = sorted(float(v) for v in values)
    q25 = _quantile(ordered, 0.25)
    q75 = _quantile(ordered, 0.75)
    return {
        "samples": len(ordered),
        "median": float(statistics.median(ordered)),
        "q25": q25,
        "q75": q75,
        "iqr": q75 - q25,
        "min": ordered[0],
        "max": ordered[-1],
    }


def build_schedule(
    inventory: dict[str, Any],
    *,
    projects: tuple[str, ...] = PROJECTS,
    workloads: tuple[str, ...] = WORKLOADS,
    arms: tuple[str, ...] = ARMS,
    reuse_counts: dict[str, tuple[int, ...]] | None = None,
    measured_blocks: int = 6,
    warmup_blocks: int = 1,
    seed: int = DEFAULT_SEED,
) -> list[dict[str, Any]]:
    """Build a deterministic randomized block schedule with balanced arm-first alternation.

    Every block executes all arms on the exact same shuffled member sequence.
    Block 0..warmup_blocks-1 are marked warmup (first-run), separated from
    measured blocks. Across measured blocks, first-position assignments are
    balanced across arms and consecutive blocks never start with the same arm
    when at least two arms are present.
    """
    if measured_blocks < 1:
        raise ValueError("measured_blocks must be at least 1")
    if warmup_blocks < 0:
        raise ValueError("warmup_blocks must be nonnegative")
    if not arms:
        raise ValueError("at least one arm is required")

    counts_map = reuse_counts or DEFAULT_REUSE_COUNTS
    wheels_by_project = {item["project"]: item for item in inventory["wheels"]}
    rng = random.Random(seed)
    scheduled: list[dict[str, Any]] = []
    run_index = 0

    for project in projects:
        if project not in wheels_by_project:
            raise ValueError(f"missing pinned wheel inventory for project {project!r}")
        wheel = wheels_by_project[project]
        for workload in workloads:
            if workload not in wheel["workloads"]:
                raise ValueError(f"missing workload {workload!r} for project {project!r}")
            working_set = wheel["workloads"][workload]["working_set"]
            base_paths = [pin["path"] for pin in working_set]
            k_values = tuple(counts_map.get(workload, (1,)))
            if not k_values or any(type(k) is not int or k < 1 for k in k_values):
                raise ValueError(f"invalid reuse counts for workload {workload!r}")

            for k in k_values:
                total_blocks = warmup_blocks + measured_blocks
                first_arms = _balanced_first_arm_sequence(arms, measured_blocks, rng)
                warmup_firsts = _balanced_first_arm_sequence(arms, warmup_blocks, rng)
                all_firsts = warmup_firsts + first_arms

                for block in range(total_blocks):
                    member_order = list(base_paths)
                    if workload != "one_pass_install":
                        rng.shuffle(member_order)
                    first_arm = all_firsts[block]
                    remaining_arms = [arm for arm in arms if arm != first_arm]
                    rng.shuffle(remaining_arms)
                    arm_order = [first_arm, *remaining_arms]
                    is_warmup = block < warmup_blocks
                    for position, arm in enumerate(arm_order):
                        scheduled.append(
                            {
                                "run_index": run_index,
                                "project": project,
                                "workload": workload,
                                "reuse_count": k,
                                "block": block,
                                "warmup": is_warmup,
                                "run_class": "first_run" if is_warmup else "measured",
                                "position": position,
                                "arm": arm,
                                "arm_order": list(arm_order),
                                "member_order": list(member_order),
                            }
                        )
                        run_index += 1
    return scheduled


def _balanced_first_arm_sequence(
    arms: tuple[str, ...], blocks: int, rng: random.Random
) -> list[str]:
    if blocks == 0:
        return []
    if len(arms) == 1:
        return [arms[0]] * blocks

    sequence: list[str] = []
    full_cycles, remainder = divmod(blocks, len(arms))
    for _ in range(full_cycles):
        cycle = list(arms)
        rng.shuffle(cycle)
        if sequence and cycle[0] == sequence[-1]:
            cycle[0], cycle[1] = cycle[1], cycle[0]
        sequence.extend(cycle)
    if remainder:
        tail = list(arms)
        rng.shuffle(tail)
        if sequence and tail[0] == sequence[-1]:
            for idx in range(1, len(tail)):
                if tail[idx] != sequence[-1]:
                    tail[0], tail[idx] = tail[idx], tail[0]
                    break
        sequence.extend(tail[:remainder])
    return sequence


def total_phase_seconds(phases: dict[str, Any]) -> float:
    return float(sum(float(phases[field]) for field in PHASE_FIELDS))


def _check_refusal_map(refusals: dict[str, Any] | None) -> list[str]:
    reasons: list[str] = []
    if not isinstance(refusals, dict):
        return ["missed_native_manifest_refusal: refusal gate record absent"]
    for label in REQUIRED_REFUSALS:
        entry = refusals.get(label)
        if not isinstance(entry, dict):
            reasons.append(f"missed_native_manifest_refusal: missing {label}")
            continue
        if entry.get("refused") is not True:
            reasons.append(f"missed_native_manifest_refusal: {label} was not refused")
        if entry.get("source_preserved") is not True:
            reasons.append(f"missed_native_manifest_refusal: {label} altered source")
        if entry.get("destination_absent") is not True:
            reasons.append(f"missed_native_manifest_refusal: {label} created destination")
    return reasons


def evaluate_arm_gates(
    observations: list[dict[str, Any]],
    *,
    refusals_by_arm: dict[str, dict[str, Any]] | None = None,
    reference_by_cell: dict[tuple[str, str, int], dict[str, Any]] | None = None,
    memory_budget_bytes: int | None = None,
) -> dict[tuple[str, str, int, str], dict[str, Any]]:
    """Evaluate mandatory admission, refusal, parity, retention, and memory gates.

    Returns a dictionary keyed by (project, workload, reuse_count, arm) with:
      - disqualified: bool
      - disqualification_reasons: list[str]
      - warmup_observations: list[dict]
      - measured_observations: list[dict]
      - peak_rss_max_bytes: int | None
    Any failure cleanly disqualifies the arm and records explicit reasons.
    """
    grouped: dict[tuple[str, str, int, str], list[dict[str, Any]]] = {}
    for obs in observations:
        key = (obs["project"], obs["workload"], obs["reuse_count"], obs["arm"])
        grouped.setdefault(key, []).append(obs)

    # Derive cell references from valid baseline observations when not explicitly provided.
    inferred_ref: dict[tuple[str, str, int], dict[str, Any]] = {}
    if reference_by_cell is not None:
        inferred_ref.update(reference_by_cell)
    else:
        for (project, workload, k, arm), rows in sorted(grouped.items()):
            cell = (project, workload, k)
            if cell in inferred_ref:
                continue
            # Prefer individual_reads as canonical parity anchor, then supported_batch.
            if arm == "individual_reads":
                inferred_ref[cell] = _extract_reference(rows[0])
        for (project, workload, k, _arm), rows in sorted(grouped.items()):
            cell = (project, workload, k)
            if cell not in inferred_ref:
                inferred_ref[cell] = _extract_reference(rows[0])

    results: dict[tuple[str, str, int, str], dict[str, Any]] = {}
    for key, rows in grouped.items():
        project, workload, k, arm = key
        reasons: list[str] = []
        ref = inferred_ref.get((project, workload, k))

        if refusals_by_arm is not None:
            reasons.extend(_check_refusal_map(refusals_by_arm.get(arm)))
        else:
            # Check per-observation refusal records if arm-level map not passed.
            obs_refusal = rows[0].get("refusal_checks")
            reasons.extend(_check_refusal_map(obs_refusal))

        warmup_rows: list[dict[str, Any]] = []
        measured_rows: list[dict[str, Any]] = []
        peak_rss_values: list[int] = []

        for row in rows:
            if row.get("warmup"):
                warmup_rows.append(row)
            else:
                measured_rows.append(row)

            # 1. Admission boundary checks.
            boundary = row.get("admission_boundary")
            if not isinstance(boundary, dict):
                reasons.append("admission_boundary_violation: boundary record missing")
            else:
                for field in (
                    "source_deleted_before_evaluation",
                    "source_deleted_before_member_consumption",
                    "independent_evidence_verified",
                    "caller_source_preserved",
                ):
                    if boundary.get(field) is not True:
                        reasons.append(f"admission_boundary_violation: {field} is not true")

            # 2. Retention bounds checks.
            retained_paths = row.get("retained_paths")
            retained_bytes = row.get("retained_bytes")
            max_retained_member_bytes = row.get("max_retained_member_bytes", 0)
            if not _is_nonnegative_int(retained_paths) or not _is_nonnegative_int(retained_bytes):
                reasons.append("retention_bound_violation: non-integer retention counters")
            elif arm == "bounded_retention":
                if retained_paths > RETENTION_MAX_PATHS:
                    reasons.append(
                        f"retention_bound_violation: retained_paths={retained_paths} > {RETENTION_MAX_PATHS}"
                    )
                if retained_bytes > RETENTION_MAX_TOTAL_BYTES:
                    reasons.append(
                        f"retention_bound_violation: retained_bytes={retained_bytes} > {RETENTION_MAX_TOTAL_BYTES}"
                    )
                if _is_nonnegative_int(max_retained_member_bytes) and (
                    max_retained_member_bytes > RETENTION_MAX_MEMBER_BYTES
                ):
                    reasons.append(
                        f"retention_bound_violation: max_retained_member_bytes={max_retained_member_bytes} > {RETENTION_MAX_MEMBER_BYTES}"
                    )
            else:
                if retained_paths != 0 or retained_bytes != 0:
                    reasons.append(
                        f"retention_bound_violation: non-retention arm {arm} retained {retained_bytes} bytes"
                    )

            # 3. Phase timing & peak RSS validation.
            phases = row.get("phases")
            if not isinstance(phases, dict):
                reasons.append("invalid_or_incomplete_measurement: phases missing")
            else:
                for field in PHASE_FIELDS:
                    if not _is_nonnegative_number(phases.get(field)):
                        reasons.append(
                            f"invalid_or_incomplete_measurement: phase {field} invalid"
                        )
            if not _is_nonnegative_number(row.get("elapsed_seconds")):
                reasons.append("invalid_or_incomplete_measurement: elapsed_seconds invalid")
            rss = row.get("peak_rss_bytes")
            if not _is_nonnegative_int(rss):
                reasons.append("invalid_or_incomplete_measurement: peak_rss_bytes invalid")
            else:
                peak_rss_values.append(rss)
                if memory_budget_bytes is not None and rss > memory_budget_bytes:
                    reasons.append(
                        f"memory_budget_exceeded: peak_rss_bytes={rss} > budget={memory_budget_bytes}"
                    )
            if (
                memory_budget_bytes is not None
                and _is_nonnegative_int(retained_bytes)
                and retained_bytes > memory_budget_bytes
            ):
                reasons.append(
                    f"memory_budget_exceeded: retained_bytes={retained_bytes} > budget={memory_budget_bytes}"
                )

            # 4. Member parity check.
            if row.get("member_parity_ok") is not True:
                reasons.append("member_hash_mismatch: member_parity_ok is not true")

            # 5. Identity and installed-tree parity against cell reference.
            identities = row.get("identities")
            if not isinstance(identities, dict):
                reasons.append("installed_tree_or_identity_mismatch: identities missing")
            elif ref is not None:
                ref_ids = ref.get("identities", {})
                for field in CORE_IDENTITIES:
                    if identities.get(field) != ref_ids.get(field):
                        reasons.append(
                            f"installed_tree_or_identity_mismatch: {field} differs from reference"
                        )
                if workload == "one_pass_install":
                    if ref_ids.get("realization_sha256") is not None and (
                        identities.get("realization_sha256") != ref_ids.get("realization_sha256")
                    ):
                        reasons.append(
                            "installed_tree_or_identity_mismatch: realization_sha256 differs"
                        )
                    if ref.get("installed_tree_sha256") is not None and (
                        row.get("installed_tree_sha256") != ref.get("installed_tree_sha256")
                    ):
                        reasons.append(
                            "installed_tree_or_identity_mismatch: installed_tree_sha256 differs"
                        )
                if ref.get("member_hashes_sha256") is not None and row.get(
                    "member_hashes_sha256"
                ) != ref.get("member_hashes_sha256"):
                    # For repeated sequences, member_hashes_sha256 depends on
                    # block order, so compare per-block when order matches.
                    if row.get("block_order_member_hashes_sha256") is not None:
                        if row.get("block_order_member_hashes_sha256") != ref.get(
                            "block_order_member_hashes_sha256"
                        ):
                            reasons.append(
                                "member_hash_mismatch: block member hash digest differs"
                            )
                    elif workload == "one_pass_install":
                        reasons.append(
                            "member_hash_mismatch: member_hashes_sha256 differs from reference"
                        )

        # Also check same-block member-hash parity across observations if block refs exist.
        if not measured_rows:
            reasons.append("invalid_or_incomplete_measurement: no measured blocks observed")

        # Deduplicate reasons while preserving order.
        unique_reasons = list(dict.fromkeys(reasons))
        results[key] = {
            "project": project,
            "workload": workload,
            "reuse_count": k,
            "arm": arm,
            "disqualified": bool(unique_reasons),
            "disqualification_reasons": unique_reasons,
            "warmup_observations": warmup_rows,
            "measured_observations": measured_rows,
            "peak_rss_max_bytes": max(peak_rss_values) if peak_rss_values else None,
        }

    # Cross-arm per-block member_hashes_sha256 parity check for identical block member orders.
    cells = {(k[0], k[1], k[2]) for k in results}
    for project, workload, k in cells:
        block_anchor: dict[int, str] = {}
        for arm in ARMS:
            entry = results.get((project, workload, k, arm))
            if entry is None:
                continue
            for row in entry["measured_observations"]:
                digest = row.get("member_hashes_sha256")
                if not digest:
                    continue
                block = row["block"]
                if block not in block_anchor and not entry["disqualified"]:
                    block_anchor[block] = digest
        for arm in ARMS:
            entry = results.get((project, workload, k, arm))
            if entry is None:
                continue
            for row in entry["measured_observations"]:
                block = row["block"]
                digest = row.get("member_hashes_sha256")
                if block in block_anchor and digest != block_anchor[block]:
                    reason = f"member_hash_mismatch: block {block} member_hashes_sha256 differs"
                    if reason not in entry["disqualification_reasons"]:
                        entry["disqualification_reasons"].append(reason)
                        entry["disqualified"] = True

    return results


def _extract_reference(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "identities": dict(row.get("identities", {})),
        "installed_tree_sha256": row.get("installed_tree_sha256"),
        "member_hashes_sha256": row.get("member_hashes_sha256"),
    }


def _observation_metric(row: dict[str, Any], metric: str) -> float:
    if metric == "total_phase_seconds":
        return total_phase_seconds(row["phases"])
    if metric == "payload_work_seconds":
        return float(row["phases"]["payload_work_seconds"])
    if metric == "elapsed_seconds":
        return float(row["elapsed_seconds"])
    raise ValueError(f"unsupported comparison metric: {metric!r}")


def compare_paired_arms(
    arm_a: str,
    rows_a: list[dict[str, Any]],
    arm_b: str,
    rows_b: list[dict[str, Any]],
    *,
    metric: str = "total_phase_seconds",
    tie_tolerance: float = DEFAULT_TIE_TOLERANCE,
) -> dict[str, Any]:
    """Compare two valid arms across complete paired measured blocks.

    Labels ties, insufficient pairs, crossing paired ratio intervals, or
    overlapping IQR intervals explicitly as 'undecided'.
    """
    by_block_a = {row["block"]: row for row in rows_a if not row.get("warmup")}
    by_block_b = {row["block"]: row for row in rows_b if not row.get("warmup")}
    shared_blocks = sorted(set(by_block_a) & set(by_block_b))
    if len(shared_blocks) < 2:
        return {
            "arm_a": arm_a,
            "arm_b": arm_b,
            "paired_blocks": len(shared_blocks),
            "winner": "undecided",
            "reason": "insufficient_paired_blocks",
        }

    values_a = [_observation_metric(by_block_a[b], metric) for b in shared_blocks]
    values_b = [_observation_metric(by_block_b[b], metric) for b in shared_blocks]
    stats_a = summarize_samples(values_a)
    stats_b = summarize_samples(values_b)

    diffs = [vb - va for va, vb in zip(values_a, values_b, strict=True)]
    ratios = [
        (va / vb) if vb > 0.0 else (1.0 if va == 0.0 else math.inf)
        for va, vb in zip(values_a, values_b, strict=True)
    ]
    finite_ratios = [r for r in ratios if math.isfinite(r)]
    ratio_summary = (
        summarize_samples(finite_ratios)
        if len(finite_ratios) == len(ratios)
        else {"samples": len(ratios), "median": math.inf, "min": min(ratios), "max": max(ratios), "q25": math.inf, "q75": math.inf, "iqr": math.inf}
    )
    diff_summary = summarize_samples(diffs)

    med_a = stats_a["median"]
    med_b = stats_b["median"]
    slower_med = max(med_a, med_b)
    rel_gap = abs(med_b - med_a) / slower_med if slower_med > 0.0 else 0.0

    winner = "undecided"
    reasons: list[str] = []

    if rel_gap < tie_tolerance:
        reasons.append("within_tie_tolerance")
    if med_a < med_b:
        if ratio_summary["max"] >= 1.0 or diff_summary["min"] <= 0.0:
            reasons.append("paired_interval_crosses_parity")
        if stats_a["q75"] >= stats_b["q25"]:
            reasons.append("overlapping_iqr_intervals")
        if not reasons:
            winner = arm_a
    elif med_b < med_a:
        if ratio_summary["min"] <= 1.0 or diff_summary["max"] >= 0.0:
            reasons.append("paired_interval_crosses_parity")
        if stats_b["q75"] >= stats_a["q25"]:
            reasons.append("overlapping_iqr_intervals")
        if not reasons:
            winner = arm_b
    else:
        reasons.append("exact_median_tie")

    return {
        "arm_a": arm_a,
        "arm_b": arm_b,
        "paired_blocks": len(shared_blocks),
        "metric": metric,
        "arm_a_stats": stats_a,
        "arm_b_stats": stats_b,
        "paired_difference_seconds": diff_summary,
        "paired_ratio_a_over_b": ratio_summary,
        "relative_median_gap": rel_gap,
        "winner": winner,
        "reason": "decisive_paired_advantage" if winner != "undecided" else ",".join(reasons),
    }


def _arm_summary_report(gate: dict[str, Any], metric: str) -> dict[str, Any]:
    measured = gate["measured_observations"]
    warmup = gate["warmup_observations"]
    result: dict[str, Any] = {
        "arm": gate["arm"],
        "disqualified": gate["disqualified"],
        "disqualification_reasons": list(gate["disqualification_reasons"]),
        "peak_rss_max_bytes": gate["peak_rss_max_bytes"],
        "warmup_samples": len(warmup),
        "measured_samples": len(measured),
    }
    if gate["disqualified"]:
        return result

    total_vals = [_observation_metric(row, "total_phase_seconds") for row in measured]
    payload_vals = [_observation_metric(row, "payload_work_seconds") for row in measured]
    rss_vals = [float(row["peak_rss_bytes"]) for row in measured]
    phase_medians = {
        field: float(statistics.median(float(row["phases"][field]) for row in measured))
        for field in PHASE_FIELDS
    }
    warmup_phases = (
        {
            field: float(statistics.median(float(row["phases"][field]) for row in warmup))
            for field in PHASE_FIELDS
        }
        if warmup
        else None
    )
    result.update(
        {
            "metric": metric,
            "primary_stats": summarize_samples([_observation_metric(row, metric) for row in measured]),
            "total_phase_seconds": summarize_samples(total_vals),
            "payload_work_seconds": summarize_samples(payload_vals),
            "peak_rss_bytes": summarize_samples(rss_vals),
            "phase_medians_seconds": phase_medians,
            "first_run_phase_medians_seconds": warmup_phases,
            "retained_bytes": measured[0]["retained_bytes"],
            "retained_paths": measured[0]["retained_paths"],
        }
    )
    return result


def select_cell_winner(
    gates_for_cell: dict[str, dict[str, Any]],
    *,
    metric: str = "total_phase_seconds",
    tie_tolerance: float = DEFAULT_TIE_TOLERANCE,
) -> dict[str, Any]:
    """Select the winning arm for one (project, workload, reuse_count, budget) cell."""
    arm_summaries = {
        arm: _arm_summary_report(gate, metric) for arm, gate in sorted(gates_for_cell.items())
    }
    disqualified = sorted(
        arm for arm, summary in arm_summaries.items() if summary["disqualified"]
    )
    eligible = [
        arm for arm, summary in arm_summaries.items() if not summary["disqualified"]
    ]

    if not eligible:
        return {
            "winner": "disqualified",
            "reason": "no_valid_arm_under_gates_and_budget",
            "eligible_arms": [],
            "disqualified_arms": disqualified,
            "arms": arm_summaries,
            "pairwise": [],
        }

    eligible.sort(key=lambda arm: arm_summaries[arm]["primary_stats"]["median"])
    if len(eligible) == 1:
        sole = eligible[0]
        return {
            "winner": sole,
            "reason": "sole_eligible_arm",
            "eligible_arms": eligible,
            "disqualified_arms": disqualified,
            "arms": arm_summaries,
            "pairwise": [],
        }

    best = eligible[0]
    pairwise: list[dict[str, Any]] = []
    undecided_with: list[str] = []
    for other in eligible[1:]:
        comp = compare_paired_arms(
            best,
            gates_for_cell[best]["measured_observations"],
            other,
            gates_for_cell[other]["measured_observations"],
            metric=metric,
            tie_tolerance=tie_tolerance,
        )
        pairwise.append(comp)
        if comp["winner"] != best:
            undecided_with.append(other)

    if undecided_with:
        return {
            "winner": "undecided",
            "reason": "tied_or_noisy_against_" + ",".join(undecided_with),
            "fastest_median_arm": best,
            "tied_or_overlapping_arms": [best, *undecided_with],
            "eligible_arms": eligible,
            "disqualified_arms": disqualified,
            "arms": arm_summaries,
            "pairwise": pairwise,
        }

    return {
        "winner": best,
        "reason": "decisive_paired_winner",
        "fastest_median_arm": best,
        "eligible_arms": eligible,
        "disqualified_arms": disqualified,
        "arms": arm_summaries,
        "pairwise": pairwise,
    }


def compute_crossover_map(
    observations: list[dict[str, Any]],
    *,
    memory_budgets_bytes: tuple[int, ...] = (
        64 * 1024 * 1024,
        128 * 1024 * 1024,
        256 * 1024 * 1024,
    ),
    refusals_by_arm: dict[str, dict[str, Any]] | None = None,
    reference_by_cell: dict[tuple[str, str, int], dict[str, Any]] | None = None,
    metric: str = "total_phase_seconds",
    tie_tolerance: float = DEFAULT_TIE_TOLERANCE,
) -> dict[str, Any]:
    """Compute the memory-budgeted crossover map across wheels, workloads, and reuse counts."""
    budgets_report: list[dict[str, Any]] = []

    for budget in memory_budgets_bytes:
        gates = evaluate_arm_gates(
            observations,
            refusals_by_arm=refusals_by_arm,
            reference_by_cell=reference_by_cell,
            memory_budget_bytes=budget,
        )
        pw_pairs = sorted({(p, w) for (p, w, _, _) in gates})
        entries: list[dict[str, Any]] = []

        for project, workload in pw_pairs:
            reuse_values = sorted({k for (p, w, k, _) in gates if p == project and w == workload})
            by_k: list[dict[str, Any]] = []
            for k in reuse_values:
                cell_gates = {
                    arm: gate
                    for (p, w, ck, arm), gate in gates.items()
                    if p == project and w == workload and ck == k
                }
                decision = select_cell_winner(
                    cell_gates, metric=metric, tie_tolerance=tie_tolerance
                )
                # Explicit retention-vs-baseline and retention-vs-batch pairwise checks.
                ret_vs_ind = _optional_pair(
                    cell_gates, "bounded_retention", "individual_reads", metric, tie_tolerance
                )
                ret_vs_batch = _optional_pair(
                    cell_gates, "bounded_retention", "supported_batch", metric, tie_tolerance
                )
                by_k.append(
                    {
                        "reuse_count": k,
                        "winner": decision["winner"],
                        "reason": decision["reason"],
                        "eligible_arms": decision["eligible_arms"],
                        "disqualified_arms": decision["disqualified_arms"],
                        "arms": decision["arms"],
                        "pairwise": decision["pairwise"],
                        "retention_vs_individual": ret_vs_ind,
                        "retention_vs_batch": ret_vs_batch,
                    }
                )

            crossover_overall = _lowest_crossover_k(
                by_k, lambda row: row["winner"] == "bounded_retention"
            )
            crossover_vs_ind = _lowest_crossover_k(
                by_k,
                lambda row: row["retention_vs_individual"] is not None
                and row["retention_vs_individual"]["winner"] == "bounded_retention",
            )
            crossover_vs_batch = _lowest_crossover_k(
                by_k,
                lambda row: row["retention_vs_batch"] is not None
                and row["retention_vs_batch"]["winner"] == "bounded_retention",
            )
            entries.append(
                {
                    "project": project,
                    "workload": workload,
                    "memory_budget_bytes": budget,
                    "reuse_counts_evaluated": reuse_values,
                    "crossover_reuse_count": crossover_overall["crossover_reuse_count"],
                    "crossover_status": crossover_overall["status"],
                    "crossover_monotonic": crossover_overall["monotonic"],
                    "crossover_vs_individual_reads": crossover_vs_ind,
                    "crossover_vs_supported_batch": crossover_vs_batch,
                    "by_reuse_count": by_k,
                }
            )
        budgets_report.append({"memory_budget_bytes": budget, "entries": entries})

    return {
        "schema": "sealr.crossover-map-analysis.v1",
        "metric": metric,
        "tie_tolerance": tie_tolerance,
        "memory_budgets": budgets_report,
    }


def _optional_pair(
    cell_gates: dict[str, dict[str, Any]],
    arm_a: str,
    arm_b: str,
    metric: str,
    tie_tolerance: float,
) -> dict[str, Any] | None:
    if arm_a not in cell_gates or arm_b not in cell_gates:
        return None
    if cell_gates[arm_a]["disqualified"] or cell_gates[arm_b]["disqualified"]:
        return {
            "arm_a": arm_a,
            "arm_b": arm_b,
            "winner": "disqualified",
            "reason": "one_or_both_arms_disqualified",
        }
    return compare_paired_arms(
        arm_a,
        cell_gates[arm_a]["measured_observations"],
        arm_b,
        cell_gates[arm_b]["measured_observations"],
        metric=metric,
        tie_tolerance=tie_tolerance,
    )


def _lowest_crossover_k(
    rows: list[dict[str, Any]], predicate: Any
) -> dict[str, Any]:
    winning_ks = [row["reuse_count"] for row in rows if predicate(row)]
    if not winning_ks:
        any_undecided = any(row["winner"] == "undecided" for row in rows)
        return {
            "crossover_reuse_count": None,
            "status": "undecided" if any_undecided else "no_decisive_crossover",
            "monotonic": True,
        }
    lowest = winning_ks[0]
    after = [row for row in rows if row["reuse_count"] >= lowest]
    monotonic = all(predicate(row) for row in after)
    return {
        "crossover_reuse_count": lowest,
        "status": "crossover_observed" if monotonic else "non_monotonic_crossover",
        "monotonic": monotonic,
    }


def _solve_linear_system(matrix: list[list[float]], rhs: list[float]) -> list[float]:
    """Solve a small dense linear system with partial pivoting (pure stdlib)."""
    n = len(rhs)
    aug = [list(matrix[i]) + [rhs[i]] for i in range(n)]
    for col in range(n):
        pivot = max(range(col, n), key=lambda r: abs(aug[r][col]))
        if abs(aug[pivot][col]) < 1e-12:
            aug[pivot][col] = 1e-12
        aug[col], aug[pivot] = aug[pivot], aug[col]
        diag = aug[col][col]
        for j in range(col, n + 1):
            aug[col][j] /= diag
        for r in range(n):
            if r == col:
                continue
            factor = aug[r][col]
            for j in range(col, n + 1):
                aug[r][j] -= factor * aug[col][j]
    return [aug[i][n] for i in range(n)]


def _fit_ridge_ols(features: list[list[float]], targets: list[float], ridge: float = 1e-6) -> list[float]:
    if not features:
        return []
    dim = len(features[0])
    xtx = [[ridge if i == j else 0.0 for j in range(dim)] for i in range(dim)]
    xty = [0.0 for _ in range(dim)]
    for row, y in zip(features, targets, strict=True):
        for i in range(dim):
            xty[i] += row[i] * y
            for j in range(dim):
                xtx[i][j] += row[i] * row[j]
    return _solve_linear_system(xtx, xty)


def _cell_feature_vector(
    wheel_info: dict[str, Any],
    workload: str,
    arm: str,
    reuse_count: int,
) -> list[float]:
    """Physical cost features available prior to running a full timing matrix."""
    wl = wheel_info["workloads"][workload]
    wheel_mb = wheel_info["source_bytes"] / (1024.0 * 1024.0)
    ws_count = int(wl["working_set_count"])
    ws_bytes = int(wl["working_set_bytes"])
    ret_paths = wl["bounded_retention_paths"]
    ret_count = len(ret_paths) if arm == "bounded_retention" else 0
    ret_bytes = int(wl["bounded_retention_bytes"]) if arm == "bounded_retention" else 0
    unret_count = max(0, ws_count - ret_count)
    unret_bytes = max(0, ws_bytes - ret_bytes)

    if arm == "individual_reads":
        worker_spawns = float(reuse_count * ws_count)
        retained_reads = 0.0
        unret_mb_read = float(reuse_count * ws_bytes) / (1024.0 * 1024.0)
    elif arm == "supported_batch":
        batches_per_pass = math.ceil(ws_count / BATCH_MAX_MEMBERS) if ws_count else 0
        worker_spawns = float(reuse_count * batches_per_pass)
        retained_reads = 0.0
        unret_mb_read = float(reuse_count * ws_bytes) / (1024.0 * 1024.0)
    else:
        unret_batches = math.ceil(unret_count / BATCH_MAX_MEMBERS) if unret_count else 0
        worker_spawns = float(reuse_count * unret_batches)
        retained_reads = float(reuse_count * ret_count)
        unret_mb_read = float(reuse_count * unret_bytes) / (1024.0 * 1024.0)

    is_install = 1.0 if workload == "one_pass_install" else 0.0
    return [
        1.0,
        wheel_mb,
        worker_spawns,
        retained_reads,
        unret_mb_read,
        is_install * (ws_count / 100.0),
    ]


def _predict_dot(weights: list[float], features: list[float]) -> float:
    return max(0.0, sum(w * x for w, x in zip(weights, features, strict=True)))


def evaluate_leave_one_wheel_out(
    inventory: dict[str, Any],
    observations: list[dict[str, Any]],
    *,
    memory_budget_bytes: int = 256 * 1024 * 1024,
    refusals_by_arm: dict[str, dict[str, Any]] | None = None,
    reference_by_cell: dict[tuple[str, str, int], dict[str, Any]] | None = None,
    pilot_observations: list[dict[str, Any]] | None = None,
    metric: str = "total_phase_seconds",
    tie_tolerance: float = DEFAULT_TIE_TOLERANCE,
    max_suboptimality: float = SHORT_PILOT_MAX_SUBOPTIMALITY,
    max_pilot_cost_ratio: float = SHORT_PILOT_MAX_COST_RATIO,
) -> dict[str, Any]:
    """Run leave-one-wheel-out prediction across deepr, primr, and recon.

    Trains on 2 pinned wheels, optionally calibrates with a short pilot slice
    on the held-out 3rd wheel, and evaluates:
      - hits: predicted valid arm within 10% of fastest valid full run
      - misses: predicted valid arm slower than 10% over fastest valid full run
      - abstentions: predictor returned 'undecided'
      - disqualifications: predictor selected a disqualified arm (or none valid)
      - short-pilot exit criterion: within 10% of fastest valid full run at
        <= 1/10 of full measurement cost with zero disqualified selections.
    """
    wheels_by_project = {item["project"]: item for item in inventory["wheels"]}
    gates = evaluate_arm_gates(
        observations,
        refusals_by_arm=refusals_by_arm,
        reference_by_cell=reference_by_cell,
        memory_budget_bytes=memory_budget_bytes,
    )
    projects = tuple(p for p in PROJECTS if p in wheels_by_project)
    if len(projects) != 3:
        raise ValueError("leave-one-wheel-out requires all three pinned wheels")

    pilot_by_project: dict[str, list[dict[str, Any]]] = {p: [] for p in projects}
    if pilot_observations is not None:
        for row in pilot_observations:
            if row["project"] in pilot_by_project:
                pilot_by_project[row["project"]].append(row)

    folds: list[dict[str, Any]] = []
    totals = {
        "evaluated_cells": 0,
        "hits": 0,
        "misses": 0,
        "abstentions": 0,
        "abstentions_on_undecided": 0,
        "abstentions_on_decided": 0,
        "disqualifications": 0,
        "no_valid_arm_cells": 0,
    }

    for held_out in projects:
        train_projects = tuple(p for p in projects if p != held_out)

        # Fit per-arm time model and conservative RSS model on the 2 training wheels.
        time_models: dict[str, list[float]] = {}
        time_rel_error: dict[str, float] = {}
        rss_models: dict[str, tuple[float, float]] = {}

        for arm in ARMS:
            feats: list[list[float]] = []
            ys: list[float] = []
            rss_ratios: list[float] = []
            rss_bases: list[float] = []
            for (p, w, k, a), gate in gates.items():
                if p not in train_projects or a != arm or gate["disqualified"]:
                    continue
                med = float(
                    statistics.median(
                        _observation_metric(row, metric)
                        for row in gate["measured_observations"]
                    )
                )
                feats.append(_cell_feature_vector(wheels_by_project[p], w, arm, k))
                ys.append(med)
                wheel_bytes = float(wheels_by_project[p]["source_bytes"])
                ret_bytes = float(gate["measured_observations"][0]["retained_bytes"])
                rss_max = float(gate["peak_rss_max_bytes"] or 0)
                rss_bases.append(rss_max)
                if wheel_bytes + ret_bytes > 0:
                    rss_ratios.append(rss_max / (wheel_bytes + ret_bytes))

            if feats:
                weights = _fit_ridge_ols(feats, ys)
                time_models[arm] = weights
                rel_errs = [
                    abs(_predict_dot(weights, x) - y) / y if y > 0 else 0.0
                    for x, y in zip(feats, ys, strict=True)
                ]
                time_rel_error[arm] = max(rel_errs) if rel_errs else 0.0
                rss_models[arm] = (
                    max(rss_bases) if rss_bases else 0.0,
                    max(rss_ratios) if rss_ratios else 1.0,
                )

        # Short-pilot calibration on held-out wheel (either supplied pilot rows
        # or automatic minimal k=1 single-block slice from held-out observations).
        pilot_rows = pilot_by_project[held_out]
        if not pilot_rows:
            pilot_rows = _default_short_pilot_slice(observations, held_out)

        pilot_cost = sum(float(row["elapsed_seconds"]) for row in pilot_rows)
        held_out_all = [row for row in observations if row["project"] == held_out]
        full_cost = sum(float(row["elapsed_seconds"]) for row in held_out_all)
        cost_ratio = (pilot_cost / full_cost) if full_cost > 0.0 else math.inf

        # Evaluate pilot gate failures (any arm failing parity/refusal/memory in
        # the pilot is immediately excluded from prediction!).
        pilot_gates = (
            evaluate_arm_gates(
                pilot_rows,
                refusals_by_arm=refusals_by_arm,
                memory_budget_bytes=memory_budget_bytes,
            )
            if pilot_rows
            else {}
        )
        pilot_disqualified_arms = {
            arm for (_, _, _, arm), g in pilot_gates.items() if g["disqualified"]
        }

        # Compute per-arm scalar calibration factor from valid pilot observations.
        calibration_scale: dict[str, float] = {arm: 1.0 for arm in ARMS}
        for arm in ARMS:
            if arm not in time_models or arm in pilot_disqualified_arms:
                continue
            ratios: list[float] = []
            for row in pilot_rows:
                if row["arm"] != arm:
                    continue
                feat = _cell_feature_vector(
                    wheels_by_project[held_out], row["workload"], arm, row["reuse_count"]
                )
                raw_pred = _predict_dot(time_models[arm], feat)
                actual = _observation_metric(row, metric)
                if raw_pred > 1e-9 and actual > 0.0:
                    ratios.append(actual / raw_pred)
            if ratios:
                calibration_scale[arm] = float(statistics.median(ratios))

        held_out_cells = sorted({(w, k) for (p, w, k, _) in gates if p == held_out})
        fold_predictions: list[dict[str, Any]] = []
        fold_counts = {
            "hits": 0,
            "misses": 0,
            "abstentions": 0,
            "abstentions_on_undecided": 0,
            "abstentions_on_decided": 0,
            "disqualifications": 0,
            "no_valid_arm_cells": 0,
        }

        for workload, k in held_out_cells:
            cell_gates = {
                arm: gate
                for (p, w, ck, arm), gate in gates.items()
                if p == held_out and w == workload and ck == k
            }
            truth = select_cell_winner(cell_gates, metric=metric, tie_tolerance=tie_tolerance)

            # Predict latency and budget eligibility for every arm not disqualified in pilot.
            predicted_times: dict[str, float] = {}
            predicted_rss: dict[str, int] = {}
            for arm in ARMS:
                if arm not in time_models or arm in pilot_disqualified_arms:
                    continue
                wl_info = wheels_by_project[held_out]["workloads"][workload]
                ret_bytes = (
                    int(wl_info["bounded_retention_bytes"])
                    if arm == "bounded_retention"
                    else 0
                )
                max_train_rss, max_rss_ratio = rss_models[arm]
                est_rss = int(
                    min(
                        max(
                            max_train_rss,
                            max_rss_ratio * (wheels_by_project[held_out]["source_bytes"] + ret_bytes),
                        ),
                        max_train_rss * 2.0 + ret_bytes,
                    )
                )
                predicted_rss[arm] = est_rss
                if est_rss > memory_budget_bytes:
                    continue
                feat = _cell_feature_vector(wheels_by_project[held_out], workload, arm, k)
                predicted_times[arm] = _predict_dot(time_models[arm], feat) * calibration_scale[arm]

            if not predicted_times:
                predicted_arm = "undecided"
                pred_reason = "no_predicted_eligible_arm"
            else:
                ranked = sorted(predicted_times.items(), key=lambda pair: pair[1])
                best_arm, best_val = ranked[0]
                if len(ranked) == 1:
                    predicted_arm = best_arm
                    pred_reason = "sole_predicted_eligible_arm"
                else:
                    second_arm, second_val = ranked[1]
                    pred_gap = (
                        (second_val - best_val) / second_val if second_val > 0.0 else 0.0
                    )
                    uncertainty = max(
                        tie_tolerance,
                        0.5 * (time_rel_error.get(best_arm, 0.0) + time_rel_error.get(second_arm, 0.0)),
                    )
                    if pred_gap < uncertainty:
                        predicted_arm = "undecided"
                        pred_reason = f"predicted_gap_within_uncertainty({pred_gap:.4f}<{uncertainty:.4f})"
                    else:
                        predicted_arm = best_arm
                        pred_reason = "predicted_fastest_valid_arm"

            # Score prediction honestly against full measured ground truth.
            valid_actual_medians = {
                arm: summary["primary_stats"]["median"]
                for arm, summary in truth["arms"].items()
                if not summary["disqualified"]
            }

            if not valid_actual_medians:
                outcome = "no_valid_arm"
                fold_counts["no_valid_arm_cells"] += 1
                suboptimality = None
            elif predicted_arm == "undecided":
                outcome = "abstention"
                fold_counts["abstentions"] += 1
                if truth["winner"] == "undecided":
                    fold_counts["abstentions_on_undecided"] += 1
                else:
                    fold_counts["abstentions_on_decided"] += 1
                suboptimality = None
            elif predicted_arm not in valid_actual_medians:
                outcome = "disqualification"
                fold_counts["disqualifications"] += 1
                suboptimality = None
            else:
                fastest_actual = min(valid_actual_medians.values())
                chosen_actual = valid_actual_medians[predicted_arm]
                suboptimality = (
                    (chosen_actual - fastest_actual) / fastest_actual
                    if fastest_actual > 0.0
                    else 0.0
                )
                if suboptimality <= max_suboptimality + 1e-12:
                    outcome = "hit"
                    fold_counts["hits"] += 1
                else:
                    outcome = "miss"
                    fold_counts["misses"] += 1

            fold_predictions.append(
                {
                    "workload": workload,
                    "reuse_count": k,
                    "predicted_arm": predicted_arm,
                    "prediction_reason": pred_reason,
                    "actual_winner": truth["winner"],
                    "actual_disqualified_arms": truth["disqualified_arms"],
                    "predicted_times_seconds": predicted_times,
                    "actual_valid_medians_seconds": valid_actual_medians,
                    "relative_suboptimality": suboptimality,
                    "outcome": outcome,
                }
            )

        for key in fold_counts:
            totals[key] += fold_counts[key]
        totals["evaluated_cells"] += len(fold_predictions)

        fold_cost_ok = cost_ratio <= max_pilot_cost_ratio + 1e-12
        fold_accuracy_ok = (
            fold_counts["disqualifications"] == 0
            and fold_counts["misses"] == 0
            and fold_counts["hits"] > 0
        )
        folds.append(
            {
                "held_out_project": held_out,
                "train_projects": list(train_projects),
                "pilot_observations_used": len(pilot_rows),
                "pilot_cost_seconds": pilot_cost,
                "full_measurement_cost_seconds": full_cost,
                "pilot_cost_ratio": cost_ratio,
                "cost_gate_passed": fold_cost_ok,
                "accuracy_gate_passed": fold_accuracy_ok,
                "exit_criterion_met": fold_cost_ok and fold_accuracy_ok,
                "counts": fold_counts,
                "predictions": fold_predictions,
            }
        )

    total_pilot_cost = sum(fold["pilot_cost_seconds"] for fold in folds)
    total_full_cost = sum(fold["full_measurement_cost_seconds"] for fold in folds)
    overall_cost_ratio = (
        total_pilot_cost / total_full_cost if total_full_cost > 0.0 else math.inf
    )
    overall_cost_ok = overall_cost_ratio <= max_pilot_cost_ratio + 1e-12
    overall_accuracy_ok = (
        totals["disqualifications"] == 0
        and totals["misses"] == 0
        and totals["hits"] > 0
    )
    decided_denominator = (
        totals["hits"]
        + totals["misses"]
        + totals["disqualifications"]
        + totals["abstentions_on_decided"]
    )
    coverage = (
        totals["hits"] / decided_denominator if decided_denominator > 0 else 0.0
    )

    return {
        "schema": "sealr.crossover-map-lowo.v1",
        "memory_budget_bytes": memory_budget_bytes,
        "metric": metric,
        "exit_criterion": {
            "max_relative_suboptimality": max_suboptimality,
            "max_pilot_cost_ratio": max_pilot_cost_ratio,
            "overall_pilot_cost_seconds": total_pilot_cost,
            "overall_full_measurement_cost_seconds": total_full_cost,
            "overall_pilot_cost_ratio": overall_cost_ratio,
            "cost_gate_passed": overall_cost_ok,
            "accuracy_gate_passed": overall_accuracy_ok,
            "decided_cell_hit_coverage": coverage,
            "exit_criterion_met": overall_cost_ok and overall_accuracy_ok,
        },
        "totals": totals,
        "folds": folds,
    }


def _default_short_pilot_slice(
    observations: list[dict[str, Any]], project: str
) -> list[dict[str, Any]]:
    """Select one minimal-k measured block from repeated_small_lookup as a bounded pilot."""
    candidates = [
        row
        for row in observations
        if row["project"] == project
        and row["workload"] == "repeated_small_lookup"
        and not row.get("warmup")
    ]
    if not candidates:
        candidates = [
            row
            for row in observations
            if row["project"] == project and not row.get("warmup")
        ]
    if not candidates:
        return []
    min_k = min(row["reuse_count"] for row in candidates)
    min_block = min(row["block"] for row in candidates if row["reuse_count"] == min_k)
    return [
        row
        for row in candidates
        if row["reuse_count"] == min_k and row["block"] == min_block
    ]
