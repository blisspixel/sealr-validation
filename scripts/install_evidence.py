"""Offline consistency check for one project or the complete installation suite."""

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
from pathlib import Path

from release_pin import load_release

ROOT = Path(__file__).resolve().parents[1]
INPUTS = (
    "Cargo.toml",
    "Cargo.lock",
    "handoff/main.rs",
    "handoff/stage.rs",
    "handoff/wheel_source.py",
    "handoff/requirements.txt",
    "handoff-origin.json",
    "artifacts.json",
    "sealr-release.json",
    "scripts/validate.py",
    "scripts/install_evidence.py",
)
REFUSALS = ["worker-version", "worker-target", "worker-abi"]
REPORT = "sealr.downstream-report.v3"
LIMIT = 1024 * 1024


def require(ok, field):
    if not ok:
        raise ValueError(f"Invalid retained evidence: {field}")


def read(path, limit=LIMIT):
    require(stat.S_ISREG(path.lstat().st_mode), path.name)
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    require(len(data) <= limit, path.name)
    return data


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate field")
    return result


def digest(data):
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def checkout(inputs=INPUTS):
    commit = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
    ).strip()
    subprocess.run(
        ["git", "diff", "--quiet", "HEAD", "--", *inputs], cwd=ROOT, check=True
    )
    # Use committed blobs so Windows checkout line endings do not alter identity.
    files = {
        name: digest(
            subprocess.check_output(["git", "show", f"{commit}:{name}"], cwd=ROOT)
        )
        for name in inputs
    }
    return {"commit": commit, "release": load_release(), "inputs": files}


def provenance():
    if os.environ.get("GITHUB_ACTIONS") != "true":
        return {"kind": "local"}
    run = os.environ["GITHUB_RUN_ID"]
    return {
        "kind": "ci",
        "job": os.environ["GITHUB_JOB"],
        "run": run,
        "attempt": os.environ["GITHUB_RUN_ATTEMPT"],
        "url": f"https://github.com/{os.environ['GITHUB_REPOSITORY']}/actions/runs/{run}",
        "sha": os.environ["GITHUB_SHA"],
    }


def check_origin(origin, commit, job="linux-handoff"):
    if origin == {"kind": "local"}:
        return
    require(set(origin) == {"kind", "run", "attempt", "job", "url", "sha"}, "CI fields")
    require(origin["job"] == job, "CI job")
    require(origin["kind"] == "ci" and origin["sha"] == commit, "CI commit")
    for key in ("run", "attempt"):
        require(re.fullmatch("[1-9][0-9]*", origin[key]), key)
    require(
        origin["url"]
        == "https://github.com/blisspixel/sealr-validation/actions/runs/"
        + origin["run"],
        "CI run URL",
    )


def check_cases(report, project):
    inventory = json.loads(read(ROOT / "artifacts.json"))["artifacts"]
    wanted = [
        item for item in inventory if project == "all" or item["project"] == project
    ]
    cases = report["artifacts"]
    require(wanted and len(wanted) == len(cases), "inventory")
    require(report["native_mismatch_refusals"] == REFUSALS, "native refusals")
    for item, case in zip(wanted, cases, strict=True):
        for key in ("project", "filename"):
            require(case[key] == item[key], key)
        for mode in ("inspect", "materialize"):
            result = case[mode]
            require(
                result["schema"] == "sealr.pypa-wheel-source-example.v1",
                "consumer schema",
            )
            require(result["source_deleted_before_python"] is True, "source deletion")
            require(result["raw_materialized"] is (mode == "materialize"), mode)
            require(result["source_sha256"] == item["sha256"], "source")
            require(
                result["artifact_sha256"] == item["expected"]["artifact_sha256"],
                "artifact",
            )
            require(
                type(result["installed_files"]) is int
                and result["installed_files"] == item["expected"]["plan_entries"] + 1,
                "installed count",
            )
            for key in (
                "archive_tree_sha256",
                "install_plan_sha256",
                "realization_sha256",
            ):
                require(
                    re.fullmatch("[0-9a-f]{64}", result[key])
                    and result[key] == case["inspect"][key],
                    key,
                )
    return [item["filename"] for item in wanted]


def manifest(data, project):
    report = json.loads(data, object_pairs_hook=unique)
    require(
        report["schema"] == REPORT and report["project"] == project, "schema or scope"
    )
    identity = checkout()
    require(report["checkout"] == identity, "checkout or release")
    origin = report["origin"]
    check_origin(origin, identity["commit"])
    return {
        "schema": "sealr.install-evidence.v2",
        "project": project,
        "checkout": identity,
        "origin": origin,
        "summary": (
            f"{project}, {origin['kind']}, {identity['commit']}, "
            f"{len(report['artifacts'])} wheels in both modes, three native refusals. "
            "Owner-maintained retained evidence only. Diagnostic timings. No rerun, producer authentication, "
            "security certification, publisher checks, application testing or independent adoption."
        ),
        "report_schema": REPORT,
        "cases": check_cases(report, project),
        "modes": ["inspect", "materialize"],
        "refusals": REFUSALS,
        "files": {"report.json": digest(data)},
    }


def verify(directory, project, export=False):
    require(not directory.is_symlink(), "bundle directory")
    expected = manifest(read(directory / "report.json"), project)
    path = directory / "installation.json"
    if export:
        with path.open("x", encoding="utf-8") as stream:
            json.dump(expected, stream, indent=2)
            stream.write("\n")
    actual = json.loads(read(path), object_pairs_hook=unique)
    require(actual == expected, "manifest mismatch")
    print(expected["summary"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["export", "check"])
    parser.add_argument("directory", type=Path)
    parser.add_argument(
        "--project", required=True, choices=["all", "deepr", "primr", "recon"]
    )
    args = parser.parse_args()
    verify(args.directory, args.project, args.action == "export")
