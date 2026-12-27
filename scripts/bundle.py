"""Check retained publisher or repeated-read evidence at a specified checkout."""

import argparse
import importlib.util
import json
import math
import re
import stat
import subprocess
from pathlib import Path

import test_publisher_content as synthetic
import validate_publisher as publisher
from install_evidence import ROOT, check_origin, checkout, digest, read, require, unique
from publisher_trace import TRACE_LIMIT, analyze_trace

HISTORY = "experiments/repeated-reads/observed-linux-wsl-2026-09-13/report.json"
SPEC = importlib.util.spec_from_file_location(
    "reads", ROOT / "experiments/repeated-reads/run.py"
)
reads = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(reads)

REFUSALS = (
    ("worker-version", "setup", "worker-artifact"),
    ("worker-target", "setup", "worker-artifact"),
    ("worker-abi", "setup", "worker-artifact"),
    ("verifier-refusal", "evidence", "verifier-refusal"),
    ("verifier-unexpected-exit", "evidence", "verifier-exit"),
    ("verifier-signal", "evidence", "verifier-exit"),
    ("duplicate-argument", "setup", "invalid-arguments"),
    ("missing-source", "acquisition", "source-copy"),
    ("malformed-archive", "admission", "archive-not-admitted"),
    ("wheel-filename-disagreement", "wheel-evaluation", "wheel-denied"),
)
OTHER = "other-2.50.11-py3-none-any.whl"


def same(left, right, field):
    # Unlike Python equality, distinguish false, 0 and 0.0 in recorded identities.
    require(
        json.dumps(left, sort_keys=True, allow_nan=False)
        == json.dumps(right, sort_keys=True, allow_nan=False),
        field,
    )


def sha(value):
    require(re.fullmatch(r"[a-f0-9]{64}", value), "digest")


def validate_reads(report):
    require(
        report["complete"] is True
        and "error" not in report
        and report["project"] == "deepr",
        "incomplete experiment",
    )
    same(
        report["design"],
        {
            "warmup_pairs": 1,
            "measured_pairs": 6,
            "passes": 2,
            "paths": 8,
            "order_seed": reads.SEED,
        },
        "design",
    )
    same(
        report["bounds"],
        {
            "case_seconds": reads.CASE_SECONDS,
            "overall_seconds": reads.TOTAL_SECONDS,
            "child_output_bytes": reads.OUTPUT_LIMIT,
            "child_file_bytes": reads.FILE_LIMIT,
            "cleanup_reserve_seconds": 5,
        },
        "bounds",
    )
    for field in ("kernel", "machine", "python"):
        require(
            isinstance(report["environment"][field], str)
            and report["environment"][field],
            field,
        )
    sha(report["binary_sha256"])
    for name in (
        "sealr-identity-verifier",
        "libexec/sealr/sealr-worker",
        "libexec/sealr/sealr-worker.manifest",
    ):
        sha(report["native_files"][name])
    artifact, historical = (
        next(
            a
            for a in json.loads(read(ROOT / filename))["artifacts"]
            if a["project"] == "deepr"
        )
        for filename in ("artifacts.json", "experiments/retention/path-pins.json")
    )
    pins = report["pins"]
    reads.verify_pins(pins, artifact, historical)
    for pin in pins["paths"]:
        sha(pin["sha256"])
    schedule = reads.schedule(pins["paths"])
    same(report["schedule"], schedule, "schedule")
    cases = report["cases"]
    baseline = None
    for case, expected in zip(cases, schedule, strict=True):
        same(case["schedule"], expected, "case order")
        observed = case["report"]
        for field in reads.IDENTITIES:
            sha(observed[field])
        reads.verify_case(observed, expected, pins, artifact, baseline)
        baseline = baseline or observed
        for field in ("admission", "evaluation", "evidence"):
            timing(observed["phase_seconds"][field])
        timing(case["elapsed_seconds"])
    timing(report["elapsed_seconds"])
    same(report["summary"], reads.summarize(cases), "summary")
    return schedule


def timing(value):
    require(
        type(value) in (int, float) and math.isfinite(value) and value >= 0, "timing"
    )


class Bundle:
    def __init__(self, directory):
        require(stat.S_ISDIR(directory.lstat().st_mode), "bundle directory")
        self.directory = directory
        self.files = {}
        self.schemas = {}

    def load(self, name, limit):
        require(name not in self.files, "duplicate evidence")
        data = read(self.directory / name, limit)
        self.files[name] = digest(data)
        return data

    def report(self, name, schema, limit=publisher.OUTPUT_LIMIT):
        data = self.load(name, limit)
        report = json.loads(data, object_pairs_hook=unique)
        require(
            report["schema"] == schema and "error" not in report,
            "report schema or error",
        )
        self.schemas[name] = schema
        return report

    def trace(self, result, label, status, filename=publisher.FILENAME):
        # Only fixed inventory names reach the filesystem. Caller paths are trace text.
        trace = result["source_open_trace"]
        name = f"publisher-traces/{label}.strace"
        caller = trace["caller"]
        require(caller.endswith(f"/{label}/{filename}"), "case source")
        raw = self.load(name, TRACE_LIMIT)
        expected = analyze_trace(raw, caller, status)
        same(trace, dict(expected, artifact=name, caller=caller), "trace summary")

    def refusal(self, row, label, stage, code, verified, findings, traced=False):
        require(row["case"] == label and row["caller_source_preserved"] is True, label)
        same(row["independent_verifier_successes"], int(verified), "verification count")
        failure = row["failure_report"]
        publisher.check_failure_report(failure, stage, code, verified)
        require(failure["finding_codes"] == findings, "findings")
        if traced:
            self.trace(
                row,
                label,
                1,
                OTHER if label == "wheel-filename-disagreement" else publisher.FILENAME,
            )
        else:
            require(row["source_open_trace"] is None, "unexpected trace")

    def publisher(self):
        trace_dir = self.directory / "publisher-traces"
        require(stat.S_ISDIR(trace_dir.lstat().st_mode), "trace directory")
        doc = self.report(
            "publisher-report.json", "sealr.downstream-publisher-report.v2"
        )
        extra = self.report("synthetic-content.json", "sealr.synthetic-content.v1")
        identity = checkout(publisher.PUBLISHER_INPUTS)
        origin = doc["origin"]
        check_origin(origin, identity["commit"], "publisher")
        for report in (doc, extra):
            same(report["checkout"], identity, "checkout")
            same(report["origin"], origin, "run or job")
        same(doc["release"], identity["release"], "release")
        require(
            doc["native_release_version"] == doc["release"]["version"], "native version"
        )
        same(
            doc["publisher_origin"],
            json.loads(read(ROOT / "publisher-origin.json")),
            "adaptation",
        )
        same(
            doc["source"],
            dict(
                publisher.IDENTITIES,
                filename=publisher.FILENAME,
                bytes=publisher.SOURCE_BYTES,
                url=publisher.SOURCE_URL,
            ),
            "wheel",
        )
        require(
            isinstance(doc["tracer_version"], str) and doc["tracer_version"], "tracer"
        )
        accepted = doc["accepted"]
        require(set(accepted) == {"baseline", "semantic-retention"}, "publisher modes")
        for label, result in accepted.items():
            publisher.check_report(
                result["example_report"], label == "semantic-retention"
            )
            require(result["caller_source_preserved"] is True, "caller")
            same(result["independent_verifier_successes"], 1, "verification count")
            self.trace(result, label, 0)
        for row, (label, stage, code) in zip(doc["refused"], REFUSALS, strict=True):
            late = label == "wheel-filename-disagreement"
            findings = {
                "malformed-archive": ["format.unsupported"],
                "wheel-filename-disagreement": ["wheel.artifact-root-disagreement"],
            }
            self.refusal(row, label, stage, code, late, findings.get(label, []), late)

        require(
            extra["synthetic"] is True
            and set(extra["cases"]) == {"baseline", "semantic"},
            "controls",
        )
        inventory = list(accepted) + [label for label, _, _ in REFUSALS]
        for mode, group in extra["cases"].items():
            control = group["control"]
            require(
                control["schema"] == "sealr.deepr-content-gate.v1"
                and control["accepted"] is True
                and control["private_source_deleted_before_evaluation"] is True,
                "synthetic control",
            )
            for field in ("canonical_view_sha256", "canonical_receipt_sha256"):
                sha(control[field])
            for field in publisher.PHASES:
                timing(control[field])
            retained = control["retained_bytes"]
            require(
                type(retained) is int
                and (retained > 0 if mode == "semantic" else retained == 0),
                "synthetic retained bytes",
            )
            same(control["installed_files"], 0, "synthetic installation")
            same(
                control["content"],
                {"required_files": 5, "javascript_files": 1, "css_files": 1},
                "content",
            )
            paths = publisher.SEMANTIC_PATHS if mode == "semantic" else []
            same(
                control["retention"],
                [{"path": p, "status": "Retained"} for p in paths],
                "retention",
            )
            for field in publisher.IDENTITIES:
                sha(control[field])
                same(
                    control[field], extra["cases"]["baseline"]["control"][field], field
                )
            inventory.append(f"control-{mode}")
            for i, (row, (path, code, _)) in enumerate(
                zip(group["refusals"], synthetic.variants(), strict=True)
            ):
                label = f"content-{mode}-{i}"
                require(row["changed_path"] == path, "changed path")
                cache = "__pycache__" in path.split("/")
                self.refusal(
                    row,
                    label,
                    "wheel-evaluation" if cache else "content",
                    "wheel-denied" if cache else code,
                    True,
                    ["wheel.pycache-payload"] if cache else [],
                    code == "missing-css",
                )
                inventory.append(label)
        expected = {Path(name).name for name in self.files if name.endswith(".strace")}
        require(
            {path.name for path in trace_dir.iterdir()} == expected, "trace inventory"
        )
        return (
            identity,
            origin,
            inventory,
            "Two released accepts, ten refusals, 26 synthetic cases and five traces",
        )

    def experiment(self, historical):
        report = self.report(
            "report.json",
            "sealr.repeated-read-experiment.v1"
            if historical
            else "sealr.repeated-read-experiment.v2",
            reads.FILE_LIMIT,
        )
        if historical:
            original = subprocess.check_output(
                ["git", "show", f"HEAD:{HISTORY}"], cwd=ROOT
            )
            same(self.files["report.json"], digest(original), "historical bytes")
            identity = {
                "commit": None,
                "release": report["release"],
                "inputs": report["consumer_sources"],
            }
            origin = {"kind": "historical-local", "run": None}
        else:
            identity = checkout(reads.INPUTS)
            same(report["checkout"], identity, "checkout")
            same(report["release"], identity["release"], "release")
            same(
                report["consumer_sources"],
                {p: identity["inputs"][p]["sha256"] for p in reads.CONSUMER},
                "consumer",
            )
            origin = report["origin"]
            check_origin(origin, identity["commit"], "repeated-reads")
        return (
            identity,
            origin,
            validate_reads(report),
            "14 repeated-read cases, 224 reads including warmup",
        )


def verify(directory, suite, export=False):
    bundle = Bundle(directory)
    if suite == "publisher":
        identity, origin, inventory, scope = bundle.publisher()
    else:
        require(suite in ("reads", "historical-reads"), "suite")
        identity, origin, inventory, scope = bundle.experiment(
            suite == "historical-reads"
        )
    summary = (
        f"{scope}. {origin['kind']}, {identity['release']['version']}, "
        f"{identity['commit'] or 'validation commit and run unavailable'}. "
        "Owner-maintained evidence only. Timings are diagnostic. No rerun, producer authentication, "
        "installation coverage, security certification, application testing or independent adoption."
    )
    expected = {
        "schema": "sealr.retained-evidence.v1",
        "suite": suite,
        "checkout": identity,
        "origin": origin,
        "cases": inventory,
        "reports": bundle.schemas,
        "files": bundle.files,
        "summary": summary,
    }
    path = directory / "bundle.json"
    if export:
        with path.open("x", encoding="utf-8") as stream:
            json.dump(expected, stream, indent=2, allow_nan=False)
            stream.write("\n")
    same(json.loads(read(path), object_pairs_hook=unique), expected, "manifest")
    print(summary)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["export", "check"])
    parser.add_argument("directory", type=Path)
    parser.add_argument(
        "--suite", required=True, choices=["publisher", "reads", "historical-reads"]
    )
    args = parser.parse_args()
    verify(args.directory, args.suite, args.action == "export")
