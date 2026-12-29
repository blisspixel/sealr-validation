# Paired crossover map for wheel retention

This experiment measures when retaining wheel contents pays off across all three
pinned validation wheels (`deepr`, `primr`, and `recon`) on the active immutable
Sealr Alpha.21 release. It reuses the existing public API, existing retention
ceilings (64 paths, 256 KiB per member, 1 MiB total), existing batch-read
ceilings (64 members, 63 MiB total), and unchanged handoff checks. It does not
change defaults, broaden admission, or add any benchmark runtime dependency.

## Workloads and arms

Every pinned wheel is evaluated on three replay workloads:

| Workload | Description | Reuse counts (`k`) |
|---|---|---|
| `one_pass_install` | Complete regular-member pass across the full wheel (with optional unchanged PyPA installer 1.0.1 bridge and installed-tree audit on Linux) | `1` |
| `repeated_small_lookup` | Repeated lookups of eight bounded small members (four semantic members plus four smallest ordinary nonempty members, fitting within 64 paths / 256 KiB / 1 MiB) | `1, 2, 4, 8, 16` |
| `mixed_size_sequence` | Mixed sequence of twelve nonempty members (four semantic, four smallest ordinary, and four largest ordinary members, including members above 256 KiB on `deepr` and `recon` that stay unretained) | `1, 2, 4, 8` |

Each `(wheel, workload, k)` cell compares three arms on the same Alpha.21
release:

- `individual_reads`: no retention plan; reads members one at a time via
  `VerifiedArchive::read_member`.
- `supported_batch`: no retention plan; reads members in bounded chunks via
  `VerifiedArchive::read_members_batch` (up to 64 members / 63 MiB).
- `bounded_retention`: configures `RetentionPlan` strictly within 64 paths,
  256 KiB per member, and 1 MiB total; serves retained members from verified
  capability memory and reads any remaining unretained members through
  `VerifiedArchive::read_members_batch`.

## Schedule, instrumentation, and mandatory disqualification gates

The scheduler in [`analysis.py`](analysis.py) builds a `seed`-deterministic
randomized block design:

- Warmup (`block == 0`, `run_class == "first_run"`) is recorded separately from
  measured paired blocks (`block >= 1`, `run_class == "measured"`).
- Within each block, all three arms execute the exact same member sequence.
- Arm execution order is randomized within blocks while balancing first-position
  counts across arms and strictly alternating which arm runs first across
  consecutive blocks. Exact `run_index` and `arm_order` are preserved in the
  report.

Each case separates phase timings (`worker_setup_seconds`,
`source_hashing_seconds`, `admission_seconds`, `evidence_verification_seconds`,
`plan_validation_seconds`, `payload_work_seconds`, and `cleanup_seconds`) and
records peak resident set size (`peak_rss_bytes`).

Before any arm can win a cell, it must pass all mandatory gates:

1. Admission boundary: independent canonical evidence verification succeeds, the
   private source pathname is deleted before wheel evaluation and member
   consumption, and the caller's original wheel remains unchanged.
2. Native-manifest refusals: mutated `worker-version`, `worker-target`, and
   `worker-abi` manifests are all refused without modifying the source or
   creating a destination.
3. Identity and output parity: source, archive-tree, artifact, install-plan,
   canonical-view, canonical-receipt, and (for full installs) realization
   identities plus installed-tree and member hashes match across arms.
4. Retention and memory-budget bounds: retention stays within 64 paths /
   256 KiB / 1 MiB (zero for non-retention arms), and `peak_rss_bytes` and
   `retained_bytes` stay within the evaluated `memory_budget_bytes`.

Any failure disqualifies the arm cleanly (`disqualified: true` with explicit
reasons). A disqualified arm is never silently selected as a winner.

## Crossover map, `undecided` ties, and leave-one-wheel-out predictor

For each `(project, workload, memory_budget_bytes)` slice, `compute_crossover_map`
reports median, IQR (`q25`, `q75`, `iqr`), min, max, and paired ratio intervals
across complete measured blocks, and identifies the lowest `crossover_reuse_count`
where `bounded_retention` decisively beats the alternatives under budget.

Ties and noisy or overlapping distributions are labeled `undecided`:

- Insufficient paired blocks (`< 2`).
- Relative median difference below `tie_tolerance` (default `0.03`).
- Paired ratio interval crossing `1.0` (or paired difference crossing `0.0`).
- Overlapping arm IQRs (`q75_fast >= q25_slow`).

`evaluate_leave_one_wheel_out` rotates across all three pinned wheels (fitting a
transparent physical cost model on two wheels and predicting the held-out third
wheel across `deepr`, `primr`, and `recon`) and evaluates the short-pilot exit
criterion: choosing a valid arm within 10% of the fastest valid full run at
`<= 1/10` of full measurement cost, reporting `hits`, `misses`, `abstentions`
(`undecided`), and `disqualifications` honestly.

## Portable offline verification and Linux execution

Portable checks run offline on Windows, macOS, and Linux using the cached wheels
in `artifacts/`:

```sh
cargo test --locked --bin crossover-map-probe
python3 -m unittest discover -s experiments/crossover-map -p 'test_*.py'
python3 experiments/crossover-map/run.py plan --binary target/debug/crossover-map-probe --output /tmp/crossover-plan.json
```

Full supervised Linux execution uses the authenticated cached Alpha.21 release
and `/usr/bin/prlimit`:

```sh
cargo build --offline --locked --release --bin crossover-map-probe
python3 experiments/crossover-map/run.py run \
  --binary target/release/crossover-map-probe \
  --native /tmp/sealr-validation-native/sealr-0.1.0-alpha.21-x86_64-unknown-linux-gnu \
  --installer-root /tmp/sealr-validation-installer \
  --output results/crossover-map-alpha21
python3 experiments/crossover-map/run.py analyze --report results/crossover-map-alpha21/report.json
```

## Non-claims

This harness provides structured downstream observations and offline model
validation for owner-maintained wheels. It does not change Sealr's public
defaults, replace real Linux timing observations with synthetic numbers, or
claim general cross-machine performance guarantees.
