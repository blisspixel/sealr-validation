# Paired downstream batch-handoff comparison

This harness compares the old per-member staging path (`VerifiedArchive::read_member`)
against the published bounded batch-read handoff path (`VerifiedArchive::read_members_batch`)
across all three pinned wheels (`deepr`, `primr`, `recon`) on the active immutable
Sealr Alpha.21 release (#13). It keeps the copied public handoff (`handoff/`),
`publisher/`, `sealr-release.json`, and `Cargo.lock` unchanged and adds zero
external runtime dependencies.

## Comparison matrix and alternating schedule

For each pinned wheel, the schedule pairs both staging paths across all four
combinations of origin and retention:

| Dimension | Values |
|---|---|
| Staging path arm | `per_member` (`read_member`) vs `batch_read` (`read_members_batch`, <= 64 members / 63 MiB) |
| Retention mode | `unretained` (no `RetentionPlan`) vs `retained` (bounded <= 64 paths / 256 KiB / 1 MiB) |
| Origin | `inspect` (`dest: None`) vs `materialize` (`dest: Some(raw)`) |

`compare.py plan` emits a deterministic alternating-order schedule with a separate
warmup block (`block == 0`) followed by balanced alternating measured blocks
(`block >= 1`: `[per_member, batch_read]` on odd blocks, `[batch_read, per_member]`
on even blocks).

## Separated timings, resource counts, and assurance gate

Each run records separated `admission_seconds`, `verification_seconds`,
`staging_seconds`, `installer_seconds`, `audit_seconds`, and `cleanup_seconds`,
along with `read_calls`, `batch_calls`, `retained_hits`, `retained_bytes`,
`unretained_reads`, and `peak_rss_bytes` (Unix `getrusage`).

`compare.py analyze` enforces a fail-closed assurance contract before comparing
timings:

1. Exact identity parity across arms, origins, and retention modes for
   `source_sha256`, `archive_tree_sha256`, `artifact_sha256`,
   `install_plan_sha256`, `realization_sha256`, and `member_inventory_sha256`.
2. Private wheel deletion before evaluation/staging (`wheel_deleted_before_install`)
   and zero post-boundary wheel opens (`post_boundary_wheel_opens == 0`).
3. All three native-manifest refusal fixtures (`worker-version`, `worker-target`,
   `worker-abi`) refused without altering the source or creating a destination.
4. Independent final output audit passed and zero surviving child processes.
5. Public retention caps respected (`<= 64` paths, `<= 256 KiB` member, `<= 1 MiB` total).

Any assurance violation marks the comparison `failed_assurance` regardless of speed.
Insufficient measured blocks (`< 2`) or overlapping IQRs are reported as `undecided`.

## Portable offline verification and Linux execution

Portable checks run offline on Linux, macOS, and Windows using cached wheels in
`artifacts/`:

```sh
cargo test --locked --bin batch-handoff-compare
python3 -m unittest discover -s experiments/batch-handoff -p 'test_*.py'
cargo run --locked --bin batch-handoff-compare -- portable-check --project all
```

On supported Linux (Ubuntu 24.04 x86_64 with Landlock ABI 3, authenticated
Alpha.21 native worker, and PyPA installer 1.0.1), `batch-handoff-compare run-linux-case`
executes full supervised installations across `inspect` and `materialize` origins,
and `compare.py analyze --report <path>` evaluates the paired phase timings.

## Non-claims

Portable `portable-check` verifies semantic/member identity parity and deletion
boundaries through the public API; it does not substitute for a controlled Linux
supervised phase-timing report under Landlock/seccomp and PyPA installer 1.0.1.
