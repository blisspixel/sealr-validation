"""Offline synthetic wheel controls and single-change publisher policy cases."""

import base64
import hashlib
import io
import json
import shutil
import sys
import tempfile
import zipfile
from pathlib import Path

from install_evidence import checkout, provenance
from validate_publisher import (
    FILENAME,
    PUBLISHER_INPUTS,
    SEMANTIC_PATHS,
    bounded_read,
    command,
    refused_case,
    require,
    run,
    verifier_wrapper,
)

REQUIRED = (
    "deepr/web/frontend/dist/index.html",
    "deepr/config/system_message.json",
    "deepr/skills/recon/skill.yaml",
    "deepr/skills/recon/prompt.md",
    "deepr/templates/documentation_research.md",
)
ASSETS = "deepr/web/frontend/dist/assets/"
FORBIDDEN = (
    "deepr/node_modules/example/index.js",
    "deepr/__pycache__/cache",
    "deepr/web/frontend-dist.zip",
    "deepr/module.pyc",
    "deepr/module.pyo",
)
INFO = "deepr_research-2.50.11.dist-info/"


def members():
    return {
        **dict.fromkeys(REQUIRED, b"{}\n"),
        ASSETS + "app.js": b"void 0;\n",
        ASSETS + "app.css": b"body {}\n",
        "deepr/__init__.py": b"def main(): pass\n",
        INFO + "METADATA": b"Metadata-Version: 2.1\nName: deepr-research\nVersion: 2.50.11\n\n",
        INFO + "WHEEL": b"Wheel-Version: 1.0\nGenerator: fixture\nRoot-Is-Purelib: true\nTag: py3-none-any\n\n",
        INFO + "entry_points.txt": b"[console_scripts]\ndeepr = deepr:main\n",
    }


def wheel(files):
    """Rebuild RECORD after every edit. ZipInfo fixes timestamps and platform."""
    output = io.BytesIO()
    record = INFO + "RECORD"
    rows = []
    with zipfile.ZipFile(output, "w") as archive:
        for path, data in sorted(files.items()):
            digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
            rows.append(f"{path},sha256={digest},{len(data)}\n")
        rows.append(f"{record},,\n")
        for path, data in [*sorted(files.items()), (record, "".join(rows).encode())]:
            entry = zipfile.ZipInfo(path)
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, data)
    return output.getvalue()


def variants():
    for path in (*REQUIRED, ASSETS + "app.js", ASSETS + "app.css"):
        files = members()
        del files[path]
        code = "missing-required-file" if path in REQUIRED else (
            "missing-javascript" if path.endswith(".js") else "missing-css"
        )
        yield path, code, wheel(files)
    for path in FORBIDDEN:
        yield path, "build-only-member", wheel({**members(), path: b"debris"})


def control(case, example, manifest, verifier, retention):
    case.mkdir()
    source = case / FILENAME
    data = wheel(members())
    source.write_bytes(data)
    wrapper, marker = verifier_wrapper(case, verifier)
    status, stdout, stderr = run(command(example, source, manifest, wrapper, retention), case, None)
    require(status == 0, f"Control failed: {stdout} {stderr}")
    report = json.loads(stdout)
    require(report["accepted"] is True and report["private_source_deleted_before_evaluation"] is True
            and report["installed_files"] == 0, "Unexpected control decision")
    require(report["content"] == {"required_files": 5, "javascript_files": 1, "css_files": 1},
            "Unexpected control inventory")
    require(report["retention"] == [{"path": p, "status": "Retained"} for p in retention],
            "Unexpected control retention")
    require(bounded_read(marker, 32) == b"verified\n", "Control verification count changed")
    require(bounded_read(source, len(data)) == data, "Control changed caller bytes")
    require(set(case.iterdir()) == {source, wrapper, marker}, "Unexpected control output")
    return report


def main(native, output):
    example = Path("target/release/publisher-content-gate").resolve(strict=True)
    manifest = native / "libexec/sealr/sealr-worker.manifest"
    verifier = native / "sealr-identity-verifier"
    tracer = shutil.which("strace")
    require(tracer is not None, "Content observation requires strace")
    identity = checkout(PUBLISHER_INPUTS)
    observations = {}
    with tempfile.TemporaryDirectory(prefix="publisher-content-") as tmp:
        root = Path(tmp)
        for mode, retention in [("baseline", ()), ("semantic", SEMANTIC_PATHS)]:
            accepted = control(root / mode, example, manifest, verifier, retention)
            failures = []
            for index, (path, failure, data) in enumerate(variants()):
                # The pinned release rejects cache directories while building the
                # install plan. Require that precise finding before application policy.
                cache = "__pycache__" in path.split("/")
                result = refused_case(
                    root, f"content-{mode}-{index}", example, manifest, verifier, data,
                    "wheel-evaluation" if cache else "content", "wheel-denied" if cache else failure,
                    expected_findings=["wheel.pycache-payload"] if cache else [],
                    evidence_verified=True, retention=retention,
                    tracer=Path(tracer) if failure == "missing-css" else None,
                    trace_directory=output.parent / "publisher-traces",
                )
                failures.append({"changed_path": path, **result})
            observations[mode] = {"control": accepted, "refusals": failures}
    require(checkout(PUBLISHER_INPUTS) == identity, "Synthetic checkout changed")
    report = {"schema": "sealr.synthetic-content.v1", "checkout": identity, "origin": provenance(),
              "synthetic": True, "cases": observations}
    output.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(strict=True), Path(sys.argv[2]))
