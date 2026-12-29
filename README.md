# Sealr downstream validation

[![Downstream validation](https://github.com/blisspixel/sealr-validation/actions/workflows/ci.yml/badge.svg)](https://github.com/blisspixel/sealr-validation/actions/workflows/ci.yml)

This project tests whether an ordinary downstream checkout can obtain an exact
Sealr source revision and authenticated native release, then make publisher
decisions and install real wheels through the admitted capability.

It is a validation project maintained by Sealr's owner. It does not establish
independent external adoption, an independent security review, a stable API,
general package-manager support, or application runtime compatibility.

## What is tested

The [publisher content gate](publisher/README.md) makes Deepr's concrete dashboard
and runtime-content decision with no installation. Required Linux CI exercises
both retention choices and ten machine-readable refusals. A bounded merged
`strace` observes both successful cases and the late wheel-semantic refusal:
the publisher deletes its private wheel copy after independent evidence
verification, and no process in the observed tree opens a wheel pathname after
that boundary. The caller's original is preserved byte for byte.
A separate synthetic check builds a tiny wheel offline, regenerating RECORD for
each edit. With and without semantic retention it accepts a control, then checks
five missing runtime files, missing JavaScript or CSS, and five kinds of build
debris. After independent verification, the pinned wheel planner rejects
`__pycache__` with `wheel.pycache-payload`. The other eleven refusals must
reach the content stage and return the exact application code.
CI records these 26 decisions in `synthetic-content.json` and traces both CSS
refusals separately from the three released-wheel traces.

The [first local Alpha.15 observation](publisher/observations/2026-09-13/README.md)
includes the complete report and three raw traces; it is not a remote CI result.

| Released wheel | Source | Members | Planned entries |
|---|---|---:|---:|
| Deepr Research 2.50.11 | GitHub release | 832 | 833 |
| Primr 1.39.13 | PyPI | 546 | 548 |
| Recon Tool 2.18.4 | PyPI | 198 | 198 |

The [controlled repeated-read experiment](experiments/repeated-reads/README.md)
measures a fixed working set through the released Linux helper.

The [paired crossover-map experiment](experiments/crossover-map/README.md)
compares individual reads, supported batch reads, and bounded retention across
all three pinned wheels under separated phase timings, parity/refusal gates,
memory budgets, and leave-one-wheel-out evaluation without changing defaults.

The [paired batch-handoff comparison](experiments/batch-handoff/README.md)
pairs per-member (`read_member`) and published batch-read (`read_members_batch`)
staging across unretained and retained modes and both `inspect` and `materialize`
origins in alternating order with fail-closed identity, refusal, and post-boundary
wheel-open gates.

[`artifacts.json`](artifacts.json) pins each download URL, byte length, SHA-256,
provenance URL, member count, plan count, and measured semantic artifact identity.
Wheel bytes are acquired during validation and are not redistributed here.

On Linux, macOS, and Windows, a public-API regression admits all three wheels,
deletes its private source copy, evaluates the wheel plan, and reads every one
of the 1,576 members through `VerifiedArchive`.

On Ubuntu 24.04 x86_64, each wheel also completes installation twice through the
authenticated Linux worker, from inspect and native materialization. The copied
public handoff independently verifies canonical evidence before source deletion.
Rust keeps the exact plan, supplies verified member blobs to installer 1.0.1,
and audits installed paths, content, executable modes, and realization identity.
The Python bridge denies wheel opens after admission. Both origins must produce
the same source, archive, artifact, plan, and realization identities.

For each project, three additional runs mutate the worker release version,
target, and bootstrap ABI. Each must be refused without consuming the input or
creating an installer destination.

Each project has its own Linux job, with a ten-minute deadline per complete
handoff and a thirty-second deadline per manifest refusal. Reports preserve the
elapsed time. A locally measured Deepr inspect handoff took 217 seconds for 834
audited output files, so the original three-minute harness deadline was too short.
Each unretained member read uses a fresh restricted worker. This validates the
boundary; its per-member overhead remains integration feedback to address.

These installations do not execute application code, install runtime dependencies,
or establish that the applications run in the test environment.

## Release and source boundary

[`sealr-release.json`](sealr-release.json) pins the release tag, full commit, and
native archive digest and length. Acquisition verifies GitHub release immutability,
the tag commit, the downloaded archive, and GitHub build provenance constrained
to the release workflow, source commit, tag, and hosted runner before extraction.

The Rust dependency uses an exact Git revision and a committed Cargo lockfile.
There is no local path patch, mutable branch dependency, private Sealr feature,
or dependency on a workspace-only Sealr tool. Alpha.21 is a GitHub-only release,
so this deliberately tests immutable Git source acquisition. It is not evidence
of a crates.io publication or completion of the registry pilot gate.

The four files in `handoff/` are the public copyable handoff from the same Sealr
release. [`handoff-origin.json`](handoff-origin.json) pins their exact hashes and
source commit. CI rejects copied-source drift, a source/native version mismatch,
path patches, or private features before transferring an input to the worker.
The copy check compares the files with the actual Cargo-resolved immutable Git
checkout, in addition to the recorded hashes.

[`publisher-origin.json`](publisher-origin.json) separately pins the released
publisher baseline and the adapted consumer. Its typed outcome checks and
structured failures come from the published Alpha.21 example. The downstream
adaptation adjusts the stage include, omits repository-only tests, and adds
source-contract and source-open observation integration. The released adaptation
input must match the exact Cargo-resolved release baseline. The library and
native dependency use the published Alpha.21 pair.

Required CI checks author identity across the complete commit history and tags,
and checks PR titles and bodies when they are created or edited. The local
commit hook checks pending metadata before a commit is created.

## Reproduce

The validation crate uses Rust 2024 and requires Rust 1.101. Development and CI
use 1.101.0. Formatting follows the 2024 style to keep the copied handoff
byte-for-byte identical to the pinned Sealr release. Use Python 3.11 or newer for the standard library TOML reader and UTC constant.
The Linux publisher and repeated-read checks require /usr/bin/prlimit from
util-linux to bound child files before execution.

```sh
python3 scripts/acquire.py
cargo test --locked -- --nocapture
```

For complete installation, use Ubuntu 24.04 x86_64 with Linux 6.8 or later,
Landlock ABI 3, and the supported seccomp setup. An authenticated `gh` session
must be able to read public release attestations.

```sh
python3 scripts/acquire_release.py --destination /tmp/sealr-validation-native
cargo build --locked --release
cargo metadata --locked --format-version 1 > /tmp/sealr-validation-metadata.json
python3 scripts/verify_source.py /tmp/sealr-validation-metadata.json
```

The [CI workflow](.github/workflows/ci.yml) contains the exact installer acquisition
and complete handoff commands. Download the artifact for each project within
30 days. Keep `report.json` and `installation.json` together in a separate
directory for each project. Neither wheels nor installation trees are needed.

### Check a retained installation report offline

Use a clean checkout of the recorded validation commit. Select the expected
project yourself. For example, to check the Deepr directory, run

```sh
python3 scripts/install_evidence.py check /path/to/deepr --project deepr
```

For a new local run, use `export` instead of `check` once to create the manifest
beside the report. It refuses to overwrite an existing manifest. Keep each run
in its own directory. Use `--project all` only for a single combined run.
Three separate project artifacts each require a separate check.

The checker compares the pinned release, consumer and lockfile hashes, project
inventory, both installation modes and three expected refusals. It checks the
report bytes and recorded provenance without contacting GitHub. Timings are
observations only. A passing check cannot authenticate the producer, prove a
live rerun or establish independent adoption or runtime compatibility.
The installation v2 manifest includes a summary and checks the job recorded
in new v3 reports. Check older bundles with their own validation commit.

### Preserve publisher evidence and repeated reads

Download the publisher artifact before the 30-day retention period expires.
Keep its directory structure, including both JSON reports, all five files in
`publisher-traces/` and the generated `bundle.json`. Keep each suite and run separate.
Use a clean checkout at the recorded validation commit. For local observations,
use `export` once in the report directory, then run the corresponding check.

!!!sh
python3 scripts/bundle.py check /path/to/publisher --suite publisher
python3 scripts/bundle.py export /path/to/reads --suite reads
python3 scripts/bundle.py check /path/to/reads --suite reads
!!!

The publisher scope requires both released-wheel decisions, ten typed refusals,
26 synthetic decisions and all five raw traces. It reanalyzes the trace bytes
and compares the recorded summaries. Both reports must agree on checkout and
local or CI origin, including CI job, run, URL and attempt. A missing synthetic
report or trace fails the check. Repeated reads require a completed v2 report,
the scheduled 14 cases and all 224 observations. The checker recomputes the
summary. No elapsed-time threshold decides acceptance.

To inspect the original local Alpha.15 repeated reads, copy the committed
`experiments/repeated-reads/observed-linux-wsl-2026-09-13/report.json` into
an empty directory. Use `--suite historical-reads` for export and check. This
scope requires the exact committed bytes and reports the validation commit and
run as unavailable. Other old reports do not acquire missing provenance.

Each manifest lists the checked files, byte counts, SHA-256 values, case
inventory and a human-readable summary. Only the named suite is covered.
No command reruns the workload or authenticates its producer. Owner-maintained
observations do not certify security, runtime behavior, performance or
independent adoption. An installation check gives no publisher coverage and
a publisher check gives no installation coverage.

## What comes next

The publisher job now provides unattended, commit-bound decision and source-open
evidence. The next measurement should separate source hashing, plan validation,
worker setup, and payload verification on repeated unretained reads. The
[controlled Alpha.15 observation](experiments/repeated-reads/observed-linux-wsl-2026-09-13/README.md)
found similar read times for six-byte and 138,704-byte members, while bounded
retention avoided several costs together. Phase measurements are needed before
attributing that difference or changing validation and cleanup behavior.

Using the checked decisions in an actual publishing workflow remains the next
deployment step. This validation repository remains maintained by Sealr's owner
and does not establish independently maintained adoption or production publisher
deployment.

The [bounded retention experiment](experiments/retention/README.md) compares
nine full installations with no retention, a semantic working set, and up to
64 explicitly selected members. It keeps the copied handoff unchanged and
requires exact evidence and installed-output parity. Its phase times are
single-run integration observations, not controlled benchmark results.
The [observed Linux run](experiments/retention/observed-linux-wsl/README.md)
passed all nine installations and three native-manifest refusals.

The committed retention reports remain historical Alpha.14 evidence, and the
first publisher and controlled repeated-read observations remain Alpha.15
evidence. New executions use the active Alpha.21 pins (carrying the published
bounded batch-read handoff) and produce new reports.
The [Alpha.16 publisher observation](publisher/observations/2026-09-13-alpha16/README.md)
records both retention choices, all ten refusals, and three source-open traces.
Existing observations are not relabeled as results from the newer release.
The [Alpha.17 publisher observation](publisher/observations/2026-09-13-alpha17/README.md)
remains historical Alpha.17 evidence. Earlier
observations preserve their original hashes and URLs; retired upstream release
URLs may no longer provide those historical inputs.

[Apache-2.0](LICENSE).
