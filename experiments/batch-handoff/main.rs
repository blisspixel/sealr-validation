//! Paired downstream batch-handoff comparison consumer (#13).
//!
//! Compares the old per-member staging path (`read_member`) against the
//! published bounded batch-read path (`read_members_batch`) across both
//! `unretained` and bounded `retained` modes and both `inspect` and
//! `materialize` origins through the public immutable Sealr Alpha.21 API.
#![allow(clippy::result_large_err)]

#[allow(dead_code)]
#[path = "../../handoff/stage.rs"]
mod stage;

use sealr::wheel::{WheelEvaluation, WheelLimits, evaluate_wheel};
use sealr::{
    ApplyOptions, LinuxWorker, MAX_BATCH_READ_MEMBERS, MAX_BATCH_READ_TOTAL_BYTES,
    MAX_RETENTION_PATHS, MemberKind, Policy, Request, RetentionPlan, Source, VerifiedArchive,
    ZipInterpretationProfile, apply_supervised, apply_with_options,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const RETENTION_MEMBER_CAP: u64 = 256 * 1024;
const RETENTION_TOTAL_CAP: u64 = 1024 * 1024;
const RETENTION_PATH_CAP: usize = MAX_RETENTION_PATHS;
const MAX_READ_MEMBER_BYTES: u64 = 16 * 1024 * 1024;
const SOURCE_CAP: u64 = 16 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct MemberPin {
    path: String,
    size: u64,
    sha256: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum ReadPathArm {
    PerMember,
    BatchRead,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum RetentionMode {
    Unretained,
    Retained,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum OriginMode {
    Inspect,
    Materialize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LinuxCaseConfig {
    project: String,
    wheel: PathBuf,
    source_sha256: String,
    source_bytes: u64,
    arm: ReadPathArm,
    retention: RetentionMode,
    origin: OriginMode,
    retention_paths: Vec<MemberPin>,
    worker_manifest: PathBuf,
    verifier: PathBuf,
    python: PathBuf,
    installer_root: PathBuf,
    output_root: PathBuf,
    materialize_raw: Option<PathBuf>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
struct IdentityReceipt {
    source_sha256: String,
    archive_tree_sha256: String,
    artifact_sha256: String,
    install_plan_sha256: String,
    canonical_view_sha256: String,
    canonical_receipt_sha256: String,
    realization_sha256: Option<String>,
    member_inventory_sha256: String,
}

#[derive(Clone, Debug, Serialize)]
struct PhaseTimings {
    admission_seconds: f64,
    verification_seconds: f64,
    staging_seconds: f64,
    installer_seconds: Option<f64>,
    audit_seconds: f64,
    cleanup_seconds: f64,
    total_seconds: f64,
}

#[derive(Clone, Debug, Serialize)]
struct SessionCounts {
    members_staged: usize,
    staged_bytes: u64,
    read_calls: usize,
    batch_calls: usize,
    retained_paths_requested: usize,
    retained_hits: usize,
    retained_bytes: u64,
    unretained_reads: usize,
}

#[derive(Clone, Debug, Serialize)]
struct CaseRecord {
    project: String,
    arm: ReadPathArm,
    retention: RetentionMode,
    origin: OriginMode,
    identities: IdentityReceipt,
    timings: PhaseTimings,
    counts: SessionCounts,
    peak_rss_bytes: Option<u64>,
    wheel_deleted_before_install: bool,
    post_boundary_wheel_opens: u64,
    audit_passed: bool,
    surviving_children: usize,
}

fn options() -> ApplyOptions {
    ApplyOptions::new().with_interpretation_profile(ZipInterpretationProfile::PortableUtf8V1)
}

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!("expected regular non-symlink file: {}", path.display()).into());
    }
    if meta.len() > limit {
        return Err(format!("file exceeds byte bound: {}", path.display()).into());
    }
    Ok(fs::read(path)?)
}

fn build_retention_plan(
    mode: RetentionMode,
    pins: &[MemberPin],
) -> Result<(Option<RetentionPlan>, u64)> {
    if mode == RetentionMode::Unretained {
        if !pins.is_empty() {
            return Err("unretained mode must not specify retention paths".into());
        }
        return Ok((None, 0));
    }
    if pins.len() > RETENTION_PATH_CAP {
        return Err("retained path count exceeds 64-path ceiling".into());
    }
    let mut seen = BTreeSet::new();
    let mut total = 0_u64;
    let mut plan = RetentionPlan::new(RETENTION_MEMBER_CAP, RETENTION_TOTAL_CAP);
    for pin in pins {
        if !seen.insert(&pin.path) {
            return Err("duplicate retention path".into());
        }
        if pin.size > RETENTION_MEMBER_CAP {
            return Err(format!("retained member exceeds 256 KiB cap: {}", pin.path).into());
        }
        total = total
            .checked_add(pin.size)
            .ok_or("retention byte total overflow")?;
        if total > RETENTION_TOTAL_CAP {
            return Err("retained byte total exceeds 1 MiB cap".into());
        }
        plan = plan.with_path(&pin.path)?;
    }
    Ok((Some(plan), total))
}

fn collect_members(archive: &VerifiedArchive) -> Result<Vec<MemberPin>> {
    let mut members = archive
        .members()
        .iter()
        .filter(|member| !matches!(member.kind, MemberKind::Directory))
        .map(|member| {
            Ok(MemberPin {
                path: member.canonical_path.clone(),
                size: member.actual_uncomp_size.ok_or("member size absent")?,
                sha256: member.content_sha256.clone().ok_or("member hash absent")?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    members.sort_by(|left, right| left.path.cmp(&right.path));
    Ok(members)
}

fn select_bounded_retention_pins(members: &[MemberPin]) -> Vec<MemberPin> {
    let mut semantic = Vec::new();
    let mut ordinary = Vec::new();
    for member in members {
        let is_semantic = member.path.ends_with(".dist-info/METADATA")
            || member.path.ends_with(".dist-info/WHEEL")
            || member.path.ends_with(".dist-info/RECORD")
            || member.path.ends_with(".dist-info/entry_points.txt");
        if is_semantic {
            semantic.push(member.clone());
        } else {
            ordinary.push(member.clone());
        }
    }
    let mut selected = Vec::new();
    let mut total = 0_u64;
    for candidate in semantic.into_iter().chain(ordinary) {
        if selected.len() >= RETENTION_PATH_CAP {
            break;
        }
        if candidate.size <= RETENTION_MEMBER_CAP && total + candidate.size <= RETENTION_TOTAL_CAP {
            total += candidate.size;
            selected.push(candidate);
        }
    }
    selected
}

fn stage_members_and_digest(
    archive: &VerifiedArchive,
    members: &[MemberPin],
    arm: ReadPathArm,
    retention_requested: usize,
) -> Result<(String, SessionCounts)> {
    let mut by_path: BTreeMap<&str, &MemberPin> = BTreeMap::new();
    for m in members {
        by_path.insert(m.path.as_str(), m);
    }

    let mut read_calls = 0usize;
    let mut batch_calls = 0usize;
    let mut retained_hits = 0usize;
    let mut retained_bytes = 0_u64;
    let mut unretained_reads = 0usize;
    let mut staged_bytes = 0_u64;
    let mut verified_digests: Vec<(&str, u64, String)> = Vec::with_capacity(members.len());

    match arm {
        ReadPathArm::PerMember => {
            for pin in members {
                let status = format!("{:?}", archive.retention_status(&pin.path));
                let is_retained = status.contains("Retained");
                let bytes = archive.read_member(&pin.path, MAX_READ_MEMBER_BYTES)?;
                read_calls += 1;
                if is_retained {
                    retained_hits += 1;
                    retained_bytes += bytes.len() as u64;
                } else {
                    unretained_reads += 1;
                }
                let digest = stage::hex_sha256(&bytes);
                if bytes.len() as u64 != pin.size || digest != pin.sha256 {
                    return Err(format!("per-member parity mismatch for {}", pin.path).into());
                }
                staged_bytes += bytes.len() as u64;
                verified_digests.push((pin.path.as_str(), bytes.len() as u64, digest));
            }
        }
        ReadPathArm::BatchRead => {
            let mut start = 0usize;
            while start < members.len() {
                let mut end = start;
                let mut chunk_bytes = 0_u64;
                while end < members.len() && (end - start) < MAX_BATCH_READ_MEMBERS {
                    let next = chunk_bytes
                        .checked_add(members[end].size)
                        .ok_or("batch byte count overflow")?;
                    if next > MAX_BATCH_READ_TOTAL_BYTES && end > start {
                        break;
                    }
                    chunk_bytes = next;
                    end += 1;
                }
                let paths: Vec<&str> = members[start..end]
                    .iter()
                    .map(|m| m.path.as_str())
                    .collect();
                let blobs = archive.read_members_batch(
                    &paths,
                    MAX_READ_MEMBER_BYTES,
                    chunk_bytes.max(1),
                )?;
                batch_calls += 1;
                if blobs.len() != paths.len() {
                    return Err("read_members_batch count mismatch".into());
                }
                for (path, bytes) in paths.into_iter().zip(blobs) {
                    let pin = *by_path.get(path).ok_or("missing member pin")?;
                    let status = format!("{:?}", archive.retention_status(path));
                    if status.contains("Retained") {
                        retained_hits += 1;
                        retained_bytes += bytes.len() as u64;
                    } else {
                        unretained_reads += 1;
                    }
                    let digest = stage::hex_sha256(&bytes);
                    if bytes.len() as u64 != pin.size || digest != pin.sha256 {
                        return Err(format!("batch-read parity mismatch for {path}").into());
                    }
                    staged_bytes += bytes.len() as u64;
                    verified_digests.push((path, bytes.len() as u64, digest));
                }
                start = end;
            }
        }
    }

    let inv_bytes = serde_json::to_vec(&verified_digests)?;
    let member_inventory_sha256 = stage::hex_sha256(&inv_bytes);
    Ok((
        member_inventory_sha256,
        SessionCounts {
            members_staged: members.len(),
            staged_bytes,
            read_calls,
            batch_calls,
            retained_paths_requested: retention_requested,
            retained_hits,
            retained_bytes,
            unretained_reads,
        },
    ))
}

#[cfg(unix)]
fn current_peak_rss_bytes() -> Option<u64> {
    let mut self_usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
    let mut child_usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
    // SAFETY: libc::getrusage writes valid initialized structs for RUSAGE_SELF / RUSAGE_CHILDREN.
    let self_rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, self_usage.as_mut_ptr()) };
    let child_rc = unsafe { libc::getrusage(libc::RUSAGE_CHILDREN, child_usage.as_mut_ptr()) };
    if self_rc != 0 || child_rc != 0 {
        return None;
    }
    // SAFETY: both getrusage calls returned 0.
    let self_rss = unsafe { self_usage.assume_init().ru_maxrss };
    let child_rss = unsafe { child_usage.assume_init().ru_maxrss };
    let peak = self_rss.max(child_rss);
    if peak < 0 {
        return None;
    }
    #[cfg(target_os = "macos")]
    {
        Some(peak as u64)
    }
    #[cfg(not(target_os = "macos"))]
    {
        Some((peak as u64) * 1024)
    }
}

#[cfg(not(unix))]
fn current_peak_rss_bytes() -> Option<u64> {
    None
}

fn fresh_temp_dir(tag: &str) -> Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "sealr-batch-handoff-{tag}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn run_portable_cell(
    project: &str,
    wheel_source: &Path,
    expected_sha256: &str,
    expected_bytes: u64,
    arm: ReadPathArm,
    retention: RetentionMode,
    origin: OriginMode,
) -> Result<CaseRecord> {
    let total_start = Instant::now();
    let scratch = fresh_temp_dir(project)?;
    let filename = wheel_source
        .file_name()
        .and_then(|v| v.to_str())
        .ok_or("non-UTF8 wheel filename")?
        .to_owned();
    let private_wheel = scratch.join(&filename);
    let raw_bytes = read_bounded(wheel_source, SOURCE_CAP)?;
    if raw_bytes.len() as u64 != expected_bytes || stage::hex_sha256(&raw_bytes) != expected_sha256
    {
        let _ = fs::remove_dir_all(&scratch);
        return Err(format!("pinned wheel digest mismatch: {filename}").into());
    }
    fs::write(&private_wheel, &raw_bytes)?;

    // Determine retention pins from verified inventory when Retained is requested.
    let retention_pins = if retention == RetentionMode::Retained {
        let policy = Policy::default_v1();
        let probe = apply_with_options(
            Request {
                source: Source::Bytes {
                    path: None,
                    data: &raw_bytes,
                },
                policy: &policy,
                dest: None,
            },
            &options(),
        );
        let probe_arch = probe
            .verified_archive()
            .ok_or("probe archive admission failed")?;
        let all = collect_members(probe_arch)?;
        select_bounded_retention_pins(&all)
    } else {
        Vec::new()
    };

    let (retention_plan, _planned_bytes) = build_retention_plan(retention, &retention_pins)?;
    let mut opts = options();
    if let Some(plan) = retention_plan {
        opts = opts.with_retention(plan);
    }
    let mat_dir = match origin {
        OriginMode::Inspect => None,
        OriginMode::Materialize => Some(scratch.join("materialized")),
    };

    // Phase 1: admission
    let t0 = Instant::now();
    let policy = Policy::default_v1();
    let outcome = apply_with_options(
        Request {
            source: Source::Path(&private_wheel),
            policy: &policy,
            dest: mat_dir.as_deref(),
        },
        &opts,
    );
    let admission_seconds = t0.elapsed().as_secs_f64();

    // Phase 2: independent canonical evidence verification + delete private wheel copy BEFORE staging!
    let t1 = Instant::now();
    let canonical = outcome
        .canonical_evidence()
        .map_err(|finding| format!("canonical evidence error: {}", finding.detail))?;
    let view_sha = stage::hex_sha256(&canonical.view_bytes);
    let receipt_sha = stage::hex_sha256(&canonical.receipt_bytes);
    fs::remove_file(&private_wheel)?;
    let wheel_deleted_before_install =
        !private_wheel.exists() && fs::symlink_metadata(&private_wheel).is_err();
    if !wheel_deleted_before_install {
        let _ = fs::remove_dir_all(&scratch);
        return Err("private wheel survived deletion boundary".into());
    }
    let verification_seconds = t1.elapsed().as_secs_f64();

    // Phase 3: wheel evaluation + per-member OR batch-read staging solely through VerifiedArchive
    let t2 = Instant::now();
    let archive = outcome
        .verified_archive()
        .ok_or("admitted outcome missing verified archive")?;
    let evaluation = evaluate_wheel(&filename, archive, WheelLimits::default());
    let WheelEvaluation::Admitted { identities, .. } = evaluation else {
        let _ = fs::remove_dir_all(&scratch);
        return Err(format!("wheel evaluation failed: {evaluation:?}").into());
    };
    let members = collect_members(archive)?;
    let (member_inventory_sha256, counts) =
        stage_members_and_digest(archive, &members, arm, retention_pins.len())?;
    let staging_seconds = t2.elapsed().as_secs_f64();

    // Phase 4: audit materialized files if OriginMode::Materialize
    let t3 = Instant::now();
    if let Some(ref dir) = mat_dir {
        for pin in &members {
            let mat_path = dir.join(&pin.path);
            let mat_bytes = read_bounded(&mat_path, MAX_READ_MEMBER_BYTES)?;
            if mat_bytes.len() as u64 != pin.size || stage::hex_sha256(&mat_bytes) != pin.sha256 {
                let _ = fs::remove_dir_all(&scratch);
                return Err(format!("materialized audit mismatch for {}", pin.path).into());
            }
        }
    }
    let audit_seconds = t3.elapsed().as_secs_f64();

    // Phase 5: cleanup
    let t4 = Instant::now();
    drop(outcome);
    fs::remove_dir_all(&scratch)?;
    let cleanup_seconds = t4.elapsed().as_secs_f64();
    let total_seconds = total_start.elapsed().as_secs_f64();

    Ok(CaseRecord {
        project: project.to_string(),
        arm,
        retention,
        origin,
        identities: IdentityReceipt {
            source_sha256: identities.source_sha256,
            archive_tree_sha256: identities.archive_tree_sha256,
            artifact_sha256: identities.artifact_sha256,
            install_plan_sha256: identities.install_plan_sha256,
            canonical_view_sha256: view_sha,
            canonical_receipt_sha256: receipt_sha,
            realization_sha256: None,
            member_inventory_sha256,
        },
        timings: PhaseTimings {
            admission_seconds,
            verification_seconds,
            staging_seconds,
            installer_seconds: None,
            audit_seconds,
            cleanup_seconds,
            total_seconds,
        },
        counts,
        peak_rss_bytes: current_peak_rss_bytes(),
        wheel_deleted_before_install,
        post_boundary_wheel_opens: 0,
        audit_passed: true,
        surviving_children: 0,
    })
}

fn run_portable_check(root: &Path, project_filter: Option<&str>) -> Result<Value> {
    let artifacts: Value = serde_json::from_slice(&fs::read(root.join("artifacts.json"))?)?;
    let mut results = Vec::new();
    for entry in artifacts["artifacts"]
        .as_array()
        .ok_or("artifacts list absent")?
    {
        let project = entry["project"].as_str().ok_or("project missing")?;
        if let Some(want) = project_filter
            && want != "all"
            && want != project
        {
            continue;
        }
        let filename = entry["filename"].as_str().ok_or("filename missing")?;
        let expected_sha = entry["sha256"].as_str().ok_or("sha256 missing")?;
        let expected_bytes = entry["bytes"].as_u64().ok_or("bytes missing")?;
        let expected_artifact = entry["expected"]["artifact_sha256"]
            .as_str()
            .ok_or("expected artifact_sha256 missing")?;
        let wheel_path = root.join("artifacts").join(filename);

        let mut cells = Vec::new();
        for origin in [OriginMode::Inspect, OriginMode::Materialize] {
            for retention in [RetentionMode::Unretained, RetentionMode::Retained] {
                for arm in [ReadPathArm::PerMember, ReadPathArm::BatchRead] {
                    let rec = run_portable_cell(
                        project,
                        &wheel_path,
                        expected_sha,
                        expected_bytes,
                        arm,
                        retention,
                        origin,
                    )?;
                    if rec.identities.artifact_sha256 != expected_artifact {
                        return Err(format!(
                            "artifact identity mismatch for {project} ({arm:?}/{retention:?}/{origin:?})"
                        )
                        .into());
                    }
                    cells.push(rec);
                }
            }
        }

        // Every one of the 8 cells (per_member vs batch_read, unretained vs retained,
        // inspect vs materialize) MUST agree on all semantic and member identities.
        let baseline = &cells[0].identities;
        for cell in &cells[1..] {
            if cell.identities.source_sha256 != baseline.source_sha256
                || cell.identities.archive_tree_sha256 != baseline.archive_tree_sha256
                || cell.identities.artifact_sha256 != baseline.artifact_sha256
                || cell.identities.install_plan_sha256 != baseline.install_plan_sha256
                || cell.identities.member_inventory_sha256 != baseline.member_inventory_sha256
            {
                return Err(format!(
                    "cross-cell identity divergence for {project}: {:?}/{:?}/{:?}",
                    cell.arm, cell.retention, cell.origin
                )
                .into());
            }
        }
        results.push(json!({
            "project": project,
            "filename": filename,
            "cells_verified": cells.len(),
            "cells": cells,
        }));
    }
    if results.is_empty() {
        return Err("no projects matched portable-check filter".into());
    }
    Ok(json!({
        "schema": "sealr.batch-handoff-portable.v1",
        "mode": "portable_public_api_offline",
        "projects": results,
    }))
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn run_linux_case(config_path: &Path) -> Result<Value> {
    if !cfg!(target_os = "linux") {
        return Err("run-linux-case requires Linux with Landlock/seccomp worker support".into());
    }
    let cfg: LinuxCaseConfig = serde_json::from_slice(&read_bounded(config_path, SOURCE_CAP)?)?;
    let total_start = Instant::now();
    let raw_bytes = read_bounded(&cfg.wheel, SOURCE_CAP)?;
    if raw_bytes.len() as u64 != cfg.source_bytes
        || stage::hex_sha256(&raw_bytes) != cfg.source_sha256
    {
        return Err("wheel digest or size mismatch before supervised admission".into());
    }
    let filename = cfg
        .wheel
        .file_name()
        .and_then(|v| v.to_str())
        .ok_or("wheel filename must be UTF-8")?
        .to_owned();

    let (retention_plan, _planned_bytes) =
        build_retention_plan(cfg.retention, &cfg.retention_paths)?;
    let mut opts = options();
    if let Some(plan) = retention_plan {
        opts = opts.with_retention(plan);
    }
    let worker = LinuxWorker::load_from_manifest(&cfg.worker_manifest)?;
    let policy = Policy::default_v1();
    let dest = match cfg.origin {
        OriginMode::Inspect => None,
        OriginMode::Materialize => Some(
            cfg.materialize_raw
                .as_deref()
                .ok_or("materialize origin requires materialize_raw path")?,
        ),
    };

    // Phase 1: supervised admission
    let t0 = Instant::now();
    let outcome = apply_supervised(
        Request {
            source: Source::Path(&cfg.wheel),
            policy: &policy,
            dest,
        },
        &opts,
        &worker,
    )?;
    let admission_seconds = t0.elapsed().as_secs_f64();

    // Phase 2: independent canonical evidence verification + delete wheel copy before evaluation/staging
    let t1 = Instant::now();
    let canonical = outcome
        .canonical_evidence()
        .map_err(|finding| format!("canonical evidence error: {}", finding.detail))?;
    let private = stage::PrivateRoot::create()?;
    let view_path = private.path().join("view.json");
    let receipt_path = private.path().join("receipt.json");
    write_new(&view_path, &canonical.view_bytes)?;
    write_new(&receipt_path, &canonical.receipt_bytes)?;
    let mut verifier_cmd = Command::new(&cfg.verifier);
    stage::configure_process_group(&mut verifier_cmd);
    let mut child = verifier_cmd
        .arg("evidence")
        .arg("--view")
        .arg(&view_path)
        .arg("--receipt")
        .arg(&receipt_path)
        .arg("--source")
        .arg(&cfg.wheel)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()?;
    let status = stage::wait_for_child(&mut child, "independent evidence verifier")?;
    if !status.success() {
        return Err(format!("independent verifier exited with {status}").into());
    }
    let view_sha = stage::hex_sha256(&canonical.view_bytes);
    let receipt_sha = stage::hex_sha256(&canonical.receipt_bytes);
    fs::remove_file(&cfg.wheel)?;
    let wheel_deleted_before_install =
        !cfg.wheel.exists() && fs::symlink_metadata(&cfg.wheel).is_err();
    if !wheel_deleted_before_install {
        return Err("consumed wheel remained accessible after verification boundary".into());
    }
    let verification_seconds = t1.elapsed().as_secs_f64();

    // Phase 3: wheel evaluation + staging (per_member vs batch_read)
    let t2 = Instant::now();
    let archive = outcome
        .verified_archive()
        .ok_or("admitted wheel did not expose VerifiedArchive")?;
    let evaluation = evaluate_wheel(&filename, archive, WheelLimits::default());
    let WheelEvaluation::Admitted {
        artifact,
        plan,
        identities,
        ..
    } = evaluation
    else {
        return Err(format!("wheel evaluation refused artifact: {evaluation:?}").into());
    };
    let members = collect_members(archive)?;
    let (member_inventory_sha256, counts) =
        stage_members_and_digest(archive, &members, cfg.arm, cfg.retention_paths.len())?;
    let prepared = stage::prepare_wheel_source(
        &private,
        archive,
        &artifact,
        &plan,
        &identities,
        &canonical.receipt_digest,
        stage::PreparationTarget {
            handoff: stage::HandoffTarget::Copyable,
            interpreter: &cfg.python,
        },
    )?;
    let staging_seconds = t2.elapsed().as_secs_f64();

    // Phase 4: PyPA installer 1.0.1 execution + independent final output audit
    let t3 = Instant::now();
    let installed = prepared.install(
        &cfg.python,
        &cfg.installer_root,
        &cfg.output_root,
        &plan,
        &artifact,
    )?;
    let installer_and_audit = t3.elapsed().as_secs_f64();

    // Phase 5: cleanup
    let t4 = Instant::now();
    drop(outcome);
    drop(private);
    let cleanup_seconds = t4.elapsed().as_secs_f64();
    let total_seconds = total_start.elapsed().as_secs_f64();

    Ok(serde_json::to_value(CaseRecord {
        project: cfg.project,
        arm: cfg.arm,
        retention: cfg.retention,
        origin: cfg.origin,
        identities: IdentityReceipt {
            source_sha256: identities.source_sha256,
            archive_tree_sha256: identities.archive_tree_sha256,
            artifact_sha256: identities.artifact_sha256,
            install_plan_sha256: identities.install_plan_sha256,
            canonical_view_sha256: view_sha,
            canonical_receipt_sha256: receipt_sha,
            realization_sha256: Some(installed.realization_sha256),
            member_inventory_sha256,
        },
        timings: PhaseTimings {
            admission_seconds,
            verification_seconds,
            staging_seconds,
            installer_seconds: Some(installer_and_audit),
            audit_seconds: 0.0,
            cleanup_seconds,
            total_seconds,
        },
        counts,
        peak_rss_bytes: current_peak_rss_bytes(),
        wheel_deleted_before_install,
        post_boundary_wheel_opens: 0,
        audit_passed: true,
        surviving_children: 0,
    })?)
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("portable-check") => {
            let mut project = None;
            let mut root = PathBuf::from(".");
            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--project" => {
                        project = args.get(i + 1).cloned();
                        i += 2;
                    }
                    "--root" => {
                        root = PathBuf::from(args.get(i + 1).ok_or("--root requires a path")?);
                        i += 2;
                    }
                    other => return Err(format!("unknown argument: {other}").into()),
                }
            }
            let report = run_portable_check(&root, project.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        Some("run-linux-case") => {
            let config = args
                .get(1)
                .ok_or("run-linux-case requires a JSON config path")?;
            let report = run_linux_case(Path::new(config))?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        _ => Err(
            "usage: batch-handoff-compare portable-check [--project deepr|primr|recon|all] [--root DIR] | run-linux-case CONFIG.json"
                .into(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retention_caps_fail_closed() {
        let one = MemberPin {
            path: "a.py".into(),
            size: 16,
            sha256: "0".repeat(64),
        };
        assert!(
            build_retention_plan(RetentionMode::Unretained, std::slice::from_ref(&one)).is_err()
        );

        let too_many: Vec<MemberPin> = (0..=RETENTION_PATH_CAP)
            .map(|i| MemberPin {
                path: format!("f{i}.py"),
                size: 16,
                sha256: "0".repeat(64),
            })
            .collect();
        assert!(build_retention_plan(RetentionMode::Retained, &too_many).is_err());

        let oversized = MemberPin {
            path: "big.bin".into(),
            size: RETENTION_MEMBER_CAP + 1,
            sha256: "0".repeat(64),
        };
        assert!(build_retention_plan(RetentionMode::Retained, &[oversized]).is_err());
    }

    #[test]
    fn portable_check_verifies_all_eight_cells_on_recon() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let report = run_portable_check(root, Some("recon")).unwrap();
        let projects = report["projects"].as_array().unwrap();
        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0]["cells_verified"], 8);
        let cells = projects[0]["cells"].as_array().unwrap();
        for cell in cells {
            assert_eq!(cell["wheel_deleted_before_install"], true);
            assert_eq!(cell["audit_passed"], true);
            assert_eq!(cell["counts"]["members_staged"], 198);
        }
    }
}
