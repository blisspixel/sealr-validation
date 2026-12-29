"""Run or analyze the paired crossover-map experiment across all three pinned wheels."""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import math
import os
import platform
import selectors
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import analysis as cm  # noqa: E402

ROOT = HERE.parents[1]
CONSUMER = (
    "Cargo.toml",
    "Cargo.lock",
    "handoff/stage.rs",
    "handoff/wheel_source.py",
    "experiments/crossover-map/main.rs",
    "experiments/crossover-map/analysis.py",
    "experiments/crossover-map/run.py",
)
INPUTS = (
    *CONSUMER,
    "artifacts.json",
    "sealr-release.json",
    "experiments/retention/path-pins.json",
    "scripts/install_evidence.py",
)
CASE_SECONDS = 600
REFUSAL_SECONDS = 30
TOTAL_SECONDS = 3600
OUTPUT_LIMIT = 4 * 1024 * 1024
FILE_LIMIT = 16 * 1024 * 1024
DEFAULT_MEMORY_BUDGETS = (
    64 * 1024 * 1024,
    128 * 1024 * 1024,
    256 * 1024 * 1024,
)
REFUSAL_CASES = (
    (
        "worker-version",
        "release_version",
        "0.0.0-mismatch",
        "worker manifest release version does not match",
    ),
    (
        "worker-target",
        "target",
        "aarch64-unknown-linux-musl",
        "worker manifest does not select the supported x86_64 Linux helper target",
    ),
    (
        "worker-abi",
        "bootstrap_abi",
        0,
        "worker manifest bootstrap ABI is unsupported",
    ),
)


def encoded(value: Any) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")


def checked_bytes(path: Path, maximum: int) -> bytes:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > maximum:
        raise RuntimeError(f"Expected bounded regular non-link file: {path}")
    with path.open("rb") as source:
        content = source.read(maximum + 1)
    if len(content) > maximum:
        raise RuntimeError(f"File exceeded its byte limit: {path}")
    return content


def sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def children() -> list[int]:
    return [int(pid) for pid in Path(f"/proc/self/task/{os.getpid()}/children").read_text().split()]


def reap(deadline: float) -> list[int]:
    observed: set[int] = set()
    while True:
        pending = children()
        if not pending:
            return sorted(observed)
        observed.update(pending)
        for pid in pending:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                os.waitpid(pid, os.WNOHANG)
            except ChildProcessError:
                pass
        if time.monotonic() >= deadline:
            raise RuntimeError("Descendant reap exceeded the reserved cleanup deadline")
        time.sleep(0.01)


def run_child(
    command: list[str],
    global_deadline: float,
    *,
    case_seconds: float = CASE_SECONDS,
    expected_failure: str | None = None,
) -> tuple[dict[str, Any], float]:
    if children():
        raise RuntimeError("Unexpected existing child before crossover-map case")
    started = time.monotonic()
    deadline = min(started + case_seconds, global_deadline - 5)
    if started >= deadline:
        raise RuntimeError("Overall experiment deadline exhausted")
    collected = {"stdout": bytearray(), "stderr": bytearray()}
    limited = ["/usr/bin/prlimit", f"--fsize={FILE_LIMIT}:{FILE_LIMIT}", "--", *command]
    child = subprocess.Popen(
        limited,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    try:
        assert child.stdout is not None and child.stderr is not None
        with selectors.DefaultSelector() as selector:
            for name, stream in (("stdout", child.stdout), ("stderr", child.stderr)):
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, selectors.EVENT_READ, name)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise RuntimeError("Experiment case exceeded its deadline")
                for key, _ in selector.select(min(0.1, remaining)):
                    chunk = os.read(key.fileobj.fileno(), 65536)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    collected[key.data].extend(chunk)
                    if sum(len(value) for value in collected.values()) > OUTPUT_LIMIT:
                        raise RuntimeError("Experiment child exceeded its output limit")
        status = child.wait(timeout=max(0.001, deadline - time.monotonic()))
        residue = reap(min(global_deadline, time.monotonic() + 5))
        if residue:
            raise RuntimeError("Experiment case left surviving descendants")
        elapsed = time.monotonic() - started
        stderr_text = collected["stderr"].decode(errors="replace")
        if expected_failure is not None:
            refused = status != 0 and expected_failure in stderr_text
            return {"refused": refused, "returncode": status, "stderr": stderr_text[:2000]}, elapsed
        if status != 0:
            raise RuntimeError(f"Experiment child exited {status}: {stderr_text[:2000]}")
        report = json.loads(collected["stdout"])
        if not isinstance(report, dict):
            raise TypeError("Experiment child did not return a JSON object")
        return report, elapsed
    except BaseException:
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        child.wait(timeout=5)
        reap(min(global_deadline, time.monotonic() + 5))
        raise
    finally:
        if child.stdout is not None:
            child.stdout.close()
        if child.stderr is not None:
            child.stderr.close()


def verify_native(native: Path, release: dict[str, Any]) -> dict[str, str]:
    archive_path = native.parent / release["native"]["filename"]
    archive = checked_bytes(archive_path, 8 * 1024 * 1024)
    if len(archive) != release["native"]["bytes"] or sha256(archive) != release["native"]["sha256"]:
        raise RuntimeError("Cached native archive differs from its immutable release pin")
    files = (
        "sealr-identity-verifier",
        "libexec/sealr/sealr-worker",
        "libexec/sealr/sealr-worker.manifest",
    )
    observed: dict[str, str] = {}
    with tarfile.open(archive_path, "r:gz") as package:
        for name in files:
            path = native / name
            content = checked_bytes(path, 8 * 1024 * 1024)
            member = package.getmember(native.name + "/" + name)
            if not member.isfile() or member.size != len(content):
                raise RuntimeError("Native member is not the expected bounded regular file")
            extracted = package.extractfile(member)
            if extracted is None or extracted.read(8 * 1024 * 1024 + 1) != content:
                raise RuntimeError("Extracted executable differs from the pinned native archive")
            observed[name] = sha256(content)
    return observed


def verify_inventory(
    inventory: dict[str, Any],
    artifacts_doc: dict[str, Any],
    retention_pins: dict[str, Any],
) -> None:
    if inventory.get("schema") != "sealr.crossover-map-inventory.v1":
        raise RuntimeError("Unexpected crossover-map inventory schema")
    bounds = inventory.get("bounds")
    if bounds != {
        "retention_max_paths": cm.RETENTION_MAX_PATHS,
        "retention_max_member_bytes": cm.RETENTION_MAX_MEMBER_BYTES,
        "retention_max_total_bytes": cm.RETENTION_MAX_TOTAL_BYTES,
        "batch_max_members": cm.BATCH_MAX_MEMBERS,
        "batch_max_total_bytes": cm.BATCH_MAX_TOTAL_BYTES,
    }:
        raise RuntimeError("Crossover-map inventory bounds disagree with public Sealr limits")
    artifacts_by_project = {item["project"]: item for item in artifacts_doc["artifacts"]}
    pins_by_project = {item["project"]: item for item in retention_pins["artifacts"]}
    wheels = inventory.get("wheels")
    if not isinstance(wheels, list) or [w["project"] for w in wheels] != list(cm.PROJECTS):
        raise RuntimeError("Inventory must cover all three pinned wheels in exact order")
    for wheel in wheels:
        project = wheel["project"]
        artifact = artifacts_by_project[project]
        pin = pins_by_project[project]
        if (
            wheel["filename"] != artifact["filename"]
            or wheel["source_bytes"] != artifact["bytes"]
            or wheel["source_sha256"] != artifact["sha256"]
            or wheel["inventory_sha256"] != pin["inventory_sha256"]
            or wheel["regular_members"] != artifact["expected"]["members"]
        ):
            raise RuntimeError(f"Inventory disagrees with pinned contract for {project}")
        for workload in cm.WORKLOADS:
            wl = wheel["workloads"][workload]
            retained = wl["bounded_retention_paths"]
            if len(retained) > cm.RETENTION_MAX_PATHS:
                raise RuntimeError(f"Retention path count exceeds 64 for {project}/{workload}")
            if any(p["size"] > cm.RETENTION_MAX_MEMBER_BYTES for p in retained):
                raise RuntimeError(f"Retained member exceeds 256 KiB for {project}/{workload}")
            total = sum(p["size"] for p in retained)
            if total > cm.RETENTION_MAX_TOTAL_BYTES or total != wl["bounded_retention_bytes"]:
                raise RuntimeError(f"Retained bytes exceed 1 MiB for {project}/{workload}")


def validate_report_roundtrip(report: dict[str, Any]) -> dict[str, Any]:
    """Validate a serialized crossover-map report and recompute crossover + LOWO analysis."""
    if report.get("schema") != "sealr.crossover-map-experiment.v1":
        raise ValueError("unexpected crossover-map report schema")
    for field in ("inventory", "schedule", "observations", "refusals_by_arm", "memory_budgets_bytes"):
        if field not in report:
            raise ValueError(f"missing required report field: {field}")
    budgets = tuple(int(b) for b in report["memory_budgets_bytes"])
    if not budgets or any(b <= 0 for b in budgets):
        raise ValueError("memory_budgets_bytes must contain positive integers")
    metric = report.get("metric", "total_phase_seconds")
    tie_tolerance = float(report.get("tie_tolerance", cm.DEFAULT_TIE_TOLERANCE))
    if not math.isfinite(tie_tolerance) or tie_tolerance < 0:
        raise ValueError("tie_tolerance must be finite and nonnegative")

    crossover = cm.compute_crossover_map(
        report["observations"],
        memory_budgets_bytes=budgets,
        refusals_by_arm=report["refusals_by_arm"],
        metric=metric,
        tie_tolerance=tie_tolerance,
    )
    lowo_budget = int(report.get("lowo_memory_budget_bytes", max(budgets)))
    lowo = cm.evaluate_leave_one_wheel_out(
        report["inventory"],
        report["observations"],
        memory_budget_bytes=lowo_budget,
        refusals_by_arm=report["refusals_by_arm"],
        pilot_observations=report.get("pilot_observations"),
        metric=metric,
        tie_tolerance=tie_tolerance,
    )
    return {
        "schema": "sealr.crossover-map-roundtrip.v1",
        "crossover_map": crossover,
        "leave_one_wheel_out": lowo,
    }


def _parse_budgets(raw: str) -> tuple[int, ...]:
    values = tuple(int(part.strip()) for part in raw.split(",") if part.strip())
    if not values or any(v <= 0 for v in values):
        raise ValueError("memory budgets must be comma-separated positive integers")
    return values


def cmd_plan(args: argparse.Namespace) -> None:
    artifacts_doc = json.loads(checked_bytes(ROOT / "artifacts.json", OUTPUT_LIMIT))
    retention_pins = json.loads(
        checked_bytes(ROOT / "experiments/retention/path-pins.json", OUTPUT_LIMIT)
    )
    if args.inventory_json:
        inventory = json.loads(checked_bytes(args.inventory_json, FILE_LIMIT))
    else:
        raw = subprocess.check_output(
            [str(args.binary.resolve()), "inventory", str(ROOT)], timeout=120
        )
        inventory = json.loads(raw)
    verify_inventory(inventory, artifacts_doc, retention_pins)
    scheduled = cm.build_schedule(
        inventory,
        measured_blocks=args.measured_blocks,
        warmup_blocks=args.warmup_blocks,
        seed=args.seed,
    )
    plan = {
        "schema": "sealr.crossover-map-plan.v1",
        "seed": args.seed,
        "warmup_blocks": args.warmup_blocks,
        "measured_blocks": args.measured_blocks,
        "total_runs": len(scheduled),
        "inventory": inventory,
        "schedule": scheduled,
    }
    if args.output:
        args.output.write_bytes(encoded(plan))
    else:
        sys.stdout.write(encoded(plan).decode("utf-8"))


def cmd_analyze(args: argparse.Namespace) -> None:
    report = json.loads(checked_bytes(args.report, FILE_LIMIT))
    result = validate_report_roundtrip(report)
    if args.output:
        args.output.write_bytes(encoded(result))
    else:
        sys.stdout.write(encoded(result).decode("utf-8"))


def cmd_run(args: argparse.Namespace) -> None:
    if platform.system() != "Linux":
        raise RuntimeError("The supervised crossover-map experiment requires Linux")
    started = time.monotonic()
    deadline = started + TOTAL_SECONDS
    if ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "Could not establish the experiment child subreaper")

    native = args.native.resolve()
    binary = args.binary.resolve()
    installer_root = args.installer_root.resolve() if args.installer_root else None
    args.output.mkdir(parents=True, exist_ok=False)

    sys.path.insert(0, str(ROOT / "scripts"))
    from install_evidence import checkout, provenance

    identity = checkout(INPUTS)
    budgets = _parse_budgets(args.memory_budgets)
    report: dict[str, Any] = {
        "schema": "sealr.crossover-map-experiment.v1",
        "complete": False,
        "checkout": identity,
        "origin": provenance(),
        "observed_at": datetime.now(UTC).isoformat(),
        "design": {
            "projects": list(cm.PROJECTS),
            "workloads": list(cm.WORKLOADS),
            "arms": list(cm.ARMS),
            "warmup_blocks": args.warmup_blocks,
            "measured_blocks": args.measured_blocks,
            "seed": args.seed,
        },
        "bounds": {
            "case_seconds": CASE_SECONDS,
            "refusal_seconds": REFUSAL_SECONDS,
            "overall_seconds": TOTAL_SECONDS,
            "child_output_bytes": OUTPUT_LIMIT,
            "child_file_bytes": FILE_LIMIT,
            "retention_max_paths": cm.RETENTION_MAX_PATHS,
            "retention_max_member_bytes": cm.RETENTION_MAX_MEMBER_BYTES,
            "retention_max_total_bytes": cm.RETENTION_MAX_TOTAL_BYTES,
        },
        "memory_budgets_bytes": list(budgets),
        "metric": "total_phase_seconds",
        "tie_tolerance": cm.DEFAULT_TIE_TOLERANCE,
        "environment": {
            "kernel": platform.release(),
            "machine": platform.machine(),
            "python": platform.python_version(),
        },
        "nonclaim": (
            "Owner-maintained local paired observations on three pinned wheels. "
            "Defaults remain unchanged; ties and noisy intervals are labeled undecided, "
            "and any failed parity, refusal, or memory-budget gate disqualifies the arm."
        ),
        "refusals_by_arm": {},
        "observations": [],
    }

    def checkpoint() -> None:
        content = encoded(report)
        if len(content) > FILE_LIMIT:
            raise RuntimeError("Crossover-map report exceeded its file bound")
        (args.output / "report.json").write_bytes(content)

    try:
        release = json.loads(checked_bytes(ROOT / "sealr-release.json", OUTPUT_LIMIT))
        artifacts_doc = json.loads(checked_bytes(ROOT / "artifacts.json", OUTPUT_LIMIT))
        retention_pins = json.loads(
            checked_bytes(ROOT / "experiments/retention/path-pins.json", OUTPUT_LIMIT)
        )
        report["release"] = release
        report["native_files"] = verify_native(native, release)
        report["binary_sha256"] = sha256(checked_bytes(binary, 32 * 1024 * 1024))
        report["consumer_sources"] = {
            name: sha256(checked_bytes(ROOT / name, OUTPUT_LIMIT)) for name in CONSUMER
        }

        for artifact in artifacts_doc["artifacts"]:
            wheel_path = ROOT / "artifacts" / artifact["filename"]
            raw = checked_bytes(wheel_path, 16 * 1024 * 1024)
            if len(raw) != artifact["bytes"] or sha256(raw) != artifact["sha256"]:
                raise RuntimeError(f"Cached wheel differs from pin: {artifact['filename']}")

        inventory, _ = run_child([str(binary), "inventory", str(ROOT)], deadline)
        verify_inventory(inventory, artifacts_doc, retention_pins)
        report["inventory"] = inventory
        scheduled = cm.build_schedule(
            inventory,
            measured_blocks=args.measured_blocks,
            warmup_blocks=args.warmup_blocks,
            seed=args.seed,
        )
        report["schedule"] = scheduled
        checkpoint()

        wheels_by_project = {w["project"]: w for w in inventory["wheels"]}
        base_manifest = json.loads(
            checked_bytes(native / "libexec/sealr/sealr-worker.manifest", OUTPUT_LIMIT)
        )

        with tempfile.TemporaryDirectory(prefix="sealr-crossover-map-", dir="/tmp") as temporary:
            temp_root = Path(temporary)
            # 1. Exercise mandatory native-manifest refusal gates for every arm.
            ref_wheel = wheels_by_project["deepr"]
            ref_original = ROOT / "artifacts" / ref_wheel["filename"]
            ref_wl = ref_wheel["workloads"]["repeated_small_lookup"]
            for arm in cm.ARMS:
                arm_refusals: dict[str, dict[str, Any]] = {}
                for label, field, bad_value, expected_text in REFUSAL_CASES:
                    case_dir = temp_root / f"refusal-{arm}-{label}"
                    case_dir.mkdir()
                    source = case_dir / ref_wheel["filename"]
                    shutil.copyfile(ref_original, source)
                    mutated = dict(base_manifest)
                    mutated[field] = bad_value
                    mutated_manifest = case_dir / "sealr-worker.manifest"
                    mutated_manifest.write_bytes(encoded(mutated))
                    dest_root = case_dir / "installed"
                    config = {
                        "project": "deepr",
                        "wheel": str(source),
                        "source_sha256": ref_wheel["source_sha256"],
                        "source_bytes": ref_wheel["source_bytes"],
                        "inventory_sha256": ref_wheel["inventory_sha256"],
                        "workload": "repeated_small_lookup",
                        "arm": arm,
                        "reuse_count": 1,
                        "working_set": ref_wl["working_set"],
                        "order": [pin["path"] for pin in ref_wl["working_set"]],
                        "retention_paths": (
                            ref_wl["bounded_retention_paths"] if arm == "bounded_retention" else []
                        ),
                        "worker_manifest": str(mutated_manifest),
                        "verifier": str(native / "sealr-identity-verifier"),
                        "installer_root": str(installer_root) if installer_root else None,
                        "output_root": str(dest_root) if installer_root else None,
                    }
                    config_path = case_dir / "config.json"
                    config_path.write_bytes(encoded(config))
                    outcome, _ = run_child(
                        [str(binary), "run", str(config_path)],
                        deadline,
                        case_seconds=REFUSAL_SECONDS,
                        expected_failure=expected_text,
                    )
                    source_ok = (
                        source.exists()
                        and sha256(checked_bytes(source, 16 * 1024 * 1024))
                        == ref_wheel["source_sha256"]
                    )
                    dest_absent = not dest_root.exists()
                    arm_refusals[label] = {
                        "refused": bool(outcome["refused"]),
                        "source_preserved": source_ok,
                        "destination_absent": dest_absent,
                    }
                report["refusals_by_arm"][arm] = arm_refusals
            checkpoint()

            # 2. Execute randomized paired block schedule.
            source_dir = temp_root / "active-source"
            source_dir.mkdir()
            config_path = temp_root / "active-case.json"
            for entry in scheduled:
                wheel = wheels_by_project[entry["project"]]
                wl = wheel["workloads"][entry["workload"]]
                original = ROOT / "artifacts" / wheel["filename"]
                source = source_dir / wheel["filename"]
                if source.exists():
                    raise RuntimeError("Previous case left its private source accessible")
                shutil.copyfile(original, source)
                out_root = None
                if entry["workload"] == "one_pass_install" and installer_root is not None:
                    out_root = temp_root / f"install-{entry['run_index']}"
                retention_paths = (
                    wl["bounded_retention_paths"] if entry["arm"] == "bounded_retention" else []
                )
                config = {
                    "project": entry["project"],
                    "wheel": str(source),
                    "source_sha256": wheel["source_sha256"],
                    "source_bytes": wheel["source_bytes"],
                    "inventory_sha256": wheel["inventory_sha256"],
                    "workload": entry["workload"],
                    "arm": entry["arm"],
                    "reuse_count": entry["reuse_count"],
                    "working_set": wl["working_set"],
                    "order": entry["member_order"],
                    "retention_paths": retention_paths,
                    "worker_manifest": str(native / "libexec/sealr/sealr-worker.manifest"),
                    "verifier": str(native / "sealr-identity-verifier"),
                    "installer_root": str(installer_root) if out_root is not None else None,
                    "output_root": str(out_root) if out_root is not None else None,
                }
                config_path.write_bytes(encoded(config))
                observed, elapsed = run_child([str(binary), "run", str(config_path)], deadline)
                if source.exists():
                    raise RuntimeError("Case did not remove its private source copy")
                if out_root is not None and out_root.exists():
                    shutil.rmtree(out_root)
                caller_ok = (
                    sha256(checked_bytes(original, 16 * 1024 * 1024)) == wheel["source_sha256"]
                )
                observed["admission_boundary"]["caller_source_preserved"] = caller_ok
                observed["max_retained_member_bytes"] = max(
                    (pin["size"] for pin in retention_paths), default=0
                )
                observed.update(
                    run_index=entry["run_index"],
                    block=entry["block"],
                    warmup=entry["warmup"],
                    run_class=entry["run_class"],
                    position=entry["position"],
                    arm_order=entry["arm_order"],
                    elapsed_seconds=elapsed,
                )
                report["observations"].append(observed)
                checkpoint()

        roundtrip = validate_report_roundtrip(report)
        report["crossover_map"] = roundtrip["crossover_map"]
        report["leave_one_wheel_out"] = roundtrip["leave_one_wheel_out"]
        report["elapsed_seconds"] = time.monotonic() - started
        if checkout(INPUTS) != identity:
            raise RuntimeError("Checkout changed during the experiment")
        report["complete"] = len(report["observations"]) == len(scheduled)
        checkpoint()
        print(f"Completed paired crossover-map observations: {args.output}", flush=True)
    except BaseException as error:
        report["error"] = str(error)
        report["elapsed_seconds"] = time.monotonic() - started
        checkpoint()
        raise


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    plan_cmd = subparsers.add_parser("plan", help="Verify wheel inventory and generate deterministic schedule")
    plan_cmd.add_argument("--binary", type=Path, default=ROOT / "target/debug/crossover-map-probe")
    plan_cmd.add_argument("--inventory-json", type=Path)
    plan_cmd.add_argument("--measured-blocks", type=int, default=6)
    plan_cmd.add_argument("--warmup-blocks", type=int, default=1)
    plan_cmd.add_argument("--seed", type=int, default=cm.DEFAULT_SEED)
    plan_cmd.add_argument("--output", type=Path)
    plan_cmd.set_defaults(func=cmd_plan)

    analyze_cmd = subparsers.add_parser("analyze", help="Validate a saved report and recompute crossover + LOWO")
    analyze_cmd.add_argument("--report", type=Path, required=True)
    analyze_cmd.add_argument("--output", type=Path)
    analyze_cmd.set_defaults(func=cmd_analyze)

    run_cmd = subparsers.add_parser("run", help="Execute the supervised Linux paired crossover-map matrix")
    run_cmd.add_argument("--native", type=Path, required=True)
    run_cmd.add_argument("--binary", type=Path, required=True)
    run_cmd.add_argument("--output", type=Path, required=True)
    run_cmd.add_argument("--installer-root", type=Path)
    run_cmd.add_argument("--measured-blocks", type=int, default=6)
    run_cmd.add_argument("--warmup-blocks", type=int, default=1)
    run_cmd.add_argument("--seed", type=int, default=cm.DEFAULT_SEED)
    run_cmd.add_argument(
        "--memory-budgets",
        default=",".join(str(b) for b in DEFAULT_MEMORY_BUDGETS),
        help="Comma-separated memory budgets in bytes",
    )
    run_cmd.set_defaults(func=cmd_run)

    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
