"""Offline retained-evidence controls. Only temporary copies are modified."""

import copy
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import bundle as b
from install_evidence import ROOT
from test_publisher_trace import CALLER, DELETE, END, PREFIX

ORIGIN = {
    "kind": "ci",
    "job": "publisher",
    "attempt": "1",
    "run": "7",
    "sha": "a" * 40,
    "url": "https://github.com/blisspixel/sealr-validation/actions/runs/7",
}


def save(path, value):
    path.write_bytes(json.dumps(value).encode())


class BundleTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.identity = {
            "commit": ORIGIN["sha"],
            "release": json.loads((ROOT / "sealr-release.json").read_bytes()),
            "inputs": {p: {"sha256": "c" * 64} for p in b.reads.CONSUMER},
        }
        checkout = patch.object(b, "checkout", return_value=self.identity)
        checkout.start()
        self.addCleanup(checkout.stop)
        self.report = self.root / "report.json"
        self.receipt = self.root / "bundle.json"

    def test_original_history(self):
        shutil.copyfile(ROOT / b.HISTORY, self.report)
        b.verify(self.root, "historical-reads", True)
        b.verify(self.root, "historical-reads")
        manifest = json.loads(self.receipt.read_bytes())
        self.assertIsNone(manifest["checkout"]["commit"])
        self.assertEqual(manifest["checkout"]["release"]["version"], "0.1.0-alpha.15")
        with self.assertRaises(ValueError):
            b.verify(self.root, "reads")
        self.report.write_bytes(self.report.read_bytes() + b" ")
        with self.assertRaises(ValueError):
            b.verify(self.root, "historical-reads")

    def test_reads(self):
        example = json.loads((ROOT / b.HISTORY).read_bytes())
        example.update(
            schema="sealr.repeated-read-experiment.v2",
            origin={"kind": "local"},
            checkout=self.identity,
            release=self.identity["release"],
            consumer_sources={p: "c" * 64 for p in b.reads.CONSUMER},
        )
        save(self.report, example)
        b.verify(self.root, "reads", True)
        b.verify(self.root, "reads")
        for change in (
            lambda r: r.update(complete=False),
            lambda r: r.update(error="interrupted"),
            lambda r: r["cases"].pop(),
            lambda r: r["cases"].append(r["cases"][0]),
            lambda r: r["cases"][1].update(schedule=r["schedule"][0]),
            lambda r: r["cases"][0]["report"]["reads"].pop(),
            lambda r: r["cases"][1]["report"].update(canonical_view_sha256="a" * 64),
            lambda r: r["summary"].update(paired_blocks=[]),
            lambda r: r["consumer_sources"].update({"Cargo.lock": "d" * 64}),
            lambda r: r.update(release={}),
            lambda r: r.update(origin=ORIGIN),
        ):
            changed = copy.deepcopy(example)
            change(changed)
            save(self.report, changed)
            with self.assertRaises((ValueError, RuntimeError)):
                b.Bundle(self.root).experiment(False)

    def trace(self, label):
        caller = "/inputs/" + label + "/" + b.publisher.FILENAME
        data = (
            (PREFIX + DELETE + END.replace("exited with 0", "exited with 1"))
            .replace(CALLER, caller)
            .replace("demo.whl", b.publisher.FILENAME)
            .encode()
        )
        name = f"publisher-traces/{label}.strace"
        (self.root / name).write_bytes(data)
        return dict(b.analyze_trace(data, caller, 1), caller=caller, artifact=name)

    def fixtures(self):
        observed = ROOT / "publisher/observations/2026-09-13-alpha17"
        shutil.copytree(observed / "publisher-traces", self.root / "publisher-traces")
        doc = json.loads((observed / "publisher-report.json").read_bytes())
        doc.update(
            schema="sealr.downstream-publisher-report.v2",
            checkout=self.identity,
            origin=ORIGIN,
            release=self.identity["release"],
            native_release_version=self.identity["release"]["version"],
            publisher_origin=json.loads((ROOT / "publisher-origin.json").read_bytes()),
        )
        for row in [*doc["accepted"].values(), doc["refused"][-1]]:
            trace = row["source_open_trace"]
            trace["caller"] = (
                (self.root / trace["artifact"])
                .read_text()
                .split('"--wheel", "')[1]
                .split('"')[0]
            )
        extra = {
            "schema": "sealr.synthetic-content.v1",
            "synthetic": True,
            "checkout": self.identity,
            "origin": ORIGIN,
            "cases": {},
        }
        for mode in ("baseline", "semantic"):
            control = copy.deepcopy(
                doc["accepted"][
                    "baseline" if mode == "baseline" else "semantic-retention"
                ]["example_report"]
            )
            control["content"]["javascript_files"] = 1
            refusals = []
            for index, (path, code, _) in enumerate(b.synthetic.variants()):
                label = f"content-{mode}-{index}"
                row = copy.deepcopy(doc["refused"][-1])
                row.update(
                    changed_path=path,
                    case=label,
                    source_open_trace=self.trace(label)
                    if code == "missing-css"
                    else None,
                )
                failure = row["failure_report"]
                if "__pycache__" in path:
                    failure["finding_codes"] = ["wheel.pycache-payload"]
                else:
                    failure.update(stage="content", code=code, finding_codes=[])
                refusals.append(row)
            extra["cases"][mode] = {"control": control, "refusals": refusals}
        return doc, extra

    def test_publisher(self):
        doc, extra = self.fixtures()
        primary = self.root / "publisher-report.json"
        secondary = self.root / "synthetic-content.json"
        save(primary, doc)
        save(secondary, extra)
        b.verify(self.root, "publisher", True)
        b.verify(self.root, "publisher")
        manifest = json.loads(self.receipt.read_bytes())
        self.assertEqual(len(manifest["files"]), 7)
        self.assertEqual(len(manifest["cases"]), 38)
        with self.assertRaises(FileExistsError):
            b.verify(self.root, "publisher", True)
        primary.write_bytes(primary.read_bytes() + b" ")
        with self.assertRaises(ValueError):
            b.verify(self.root, "publisher")
        for change in (
            lambda d, e: d.update(release={}),
            lambda d, e: d["refused"].pop(),
            lambda d, e: d["refused"][2].update(case="worker-version"),
            lambda d, e: d["accepted"]["baseline"]["source_open_trace"].update(
                processes=0
            ),
            lambda d, e: d["accepted"]["baseline"].update(
                independent_verifier_successes=True
            ),
            lambda d, e: e.update(origin={"kind": "local"}),
            lambda d, e: e.update(origin=dict(ORIGIN, attempt="2")),
            lambda d, e: e.update(origin=dict(ORIGIN, job="linux-handoff")),
            lambda d, e: e["cases"]["baseline"]["refusals"].pop(),
            lambda d, e: e["cases"]["semantic"]["control"].update(accepted=False),
        ):
            copied = copy.deepcopy(doc), copy.deepcopy(extra)
            change(*copied)
            save(primary, copied[0])
            save(secondary, copied[1])
            with self.assertRaises((ValueError, RuntimeError)):
                b.Bundle(self.root).publisher()
        save(primary, doc)
        save(secondary, extra)
        trace = self.root / "publisher-traces/baseline.strace"
        raw = trace.read_bytes()
        for content in (
            raw[:-1],
            raw.replace(b"execve", b"execvX"),
            b"x" * (b.TRACE_LIMIT + 1),
        ):
            trace.write_bytes(content)
            with self.assertRaises((ValueError, RuntimeError)):
                b.verify(self.root, "publisher")
        trace.unlink()
        with self.assertRaises(FileNotFoundError):
            b.verify(self.root, "publisher")


if __name__ == "__main__":
    unittest.main()
