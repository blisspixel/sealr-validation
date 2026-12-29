//! Paired crossover-map probe through the released public Sealr capability.
#![allow(clippy::result_large_err)]

#[allow(dead_code)]
#[path = "../../handoff/stage.rs"]
mod stage;

use sealr::wheel::{
    ExecutableDisposition, InstallScheme, InstallTransform, RealizedOutput, RecordBinding,
    WheelArtifactIR, WheelEvaluation, WheelIdentities, WheelInstallPlan, WheelLimits,
    evaluate_wheel, realize_identity,
};
use sealr::{
    ApplyOptions, LinuxWorker, MAX_BATCH_READ_MEMBERS, MAX_BATCH_READ_TOTAL_BYTES,
    MAX_RETENTION_PATHS, MemberKind, Policy, Request, RetentionPlan, Source, VerifiedArchive,
    ZipInterpretationProfile, apply_supervised, apply_with_options,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const RETENTION_MEMBER_CAP: u64 = 256 * 1024;
const RETENTION_TOTAL_CAP: u64 = 1024 * 1024;
const RETENTION_PATH_CAP: usize = MAX_RETENTION_PATHS;
const MAX_READ_MEMBER_BYTES: u64 = 16 * 1024 * 1024;
const MAX_ONE_PASS_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
const SOURCE_CAP: u64 = 16 * 1024 * 1024;
const MAX_MANIFEST_BYTES: usize = 16 * 1024 * 1024;
const MAX_REPORT_BYTES: u64 = 16 * 1024 * 1024;
const MANIFEST_SCHEMA: &str = "sealr.pypa-wheel-source.v1";
const ADAPTER_ID: &str = "pypa-installer-1.0.1-wheel-source";
const REPORT_SCHEMA: &str = "sealr.pypa-wheel-source-report.v1";

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct MemberPin {
    path: String,
    size: u64,
    sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RunConfig {
    project: String,
    wheel: PathBuf,
    source_sha256: String,
    source_bytes: u64,
    inventory_sha256: String,
    workload: String,
    arm: String,
    reuse_count: usize,
    working_set: Vec<MemberPin>,
    order: Vec<String>,
    retention_paths: Vec<MemberPin>,
    worker_manifest: PathBuf,
    verifier: PathBuf,
    installer_root: Option<PathBuf>,
    output_root: Option<PathBuf>,
}

#[derive(Serialize)]
struct HandoffManifest<'a> {
    schema: &'static str,
    adapter: &'static str,
    installer_version: &'static str,
    installer_wheel_sha256: &'static str,
    canonical_receipt_sha256: &'a str,
    artifact_sha256: &'a str,
    install_plan_sha256: &'a str,
    distribution: &'a str,
    version: &'a str,
    dist_info_dir: &'a str,
    data_dir: &'a str,
    interpreter: &'static str,
    target_model: &'static str,
    installer_policy: &'static str,
    members: Vec<HandoffMember>,
}

#[derive(Serialize)]
struct HandoffMember {
    index: usize,
    path: String,
    blob: String,
    sha256: String,
    size: u64,
    record_hash: String,
    record_size: String,
    executable: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BridgeReport {
    schema: String,
    adapter: String,
    installer_version: String,
    manifest_sha256: String,
    canonical_receipt_sha256: String,
    wheel_open_audit: String,
    repeatable_member_reads: usize,
    installed_files: Vec<stage::InstalledFile>,
}

fn options() -> ApplyOptions {
    ApplyOptions::new().with_interpretation_profile(ZipInterpretationProfile::PortableUtf8V1)
}

fn source_bytes(path: &Path) -> Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > SOURCE_CAP {
        return Err("source must be a bounded regular non-link file".into());
    }
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(SOURCE_CAP + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 != metadata.len() || bytes.len() as u64 > SOURCE_CAP {
        return Err("source size changed while reading".into());
    }
    Ok(bytes)
}

fn inventory(archive: &VerifiedArchive) -> Result<Vec<MemberPin>> {
    let mut members = archive
        .members()
        .iter()
        .filter(|member| !matches!(member.kind, MemberKind::Directory))
        .map(|member| {
            Ok(MemberPin {
                path: member.canonical_path.clone(),
                size: member.actual_uncomp_size.ok_or("member size absent")?,
                sha256: member
                    .content_sha256
                    .clone()
                    .ok_or("member digest absent")?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    members.sort_by(|left, right| left.path.cmp(&right.path));
    Ok(members)
}

fn inventory_digest(members: &[MemberPin]) -> Result<String> {
    Ok(stage::hex_sha256(&serde_json::to_vec(members)?))
}

fn is_semantic_member(path: &str) -> bool {
    path.rsplit_once('/').is_some_and(|(root, leaf)| {
        root.ends_with(".dist-info")
            && !root.contains('/')
            && matches!(leaf, "METADATA" | "WHEEL" | "RECORD" | "entry_points.txt")
    })
}

fn select_semantic(members: &[MemberPin]) -> Result<Vec<MemberPin>> {
    let semantic = members
        .iter()
        .filter(|member| is_semantic_member(&member.path))
        .cloned()
        .collect::<Vec<_>>();
    for required in ["METADATA", "WHEEL", "RECORD"] {
        if semantic
            .iter()
            .filter(|member| member.path.ends_with(&format!("/{required}")))
            .count()
            != 1
        {
            return Err(format!("inventory lacks unique semantic member {required}").into());
        }
    }
    if semantic
        .iter()
        .any(|member| member.size == 0 || member.size > RETENTION_MEMBER_CAP)
        || semantic.iter().map(|member| member.size).sum::<u64>() > RETENTION_TOTAL_CAP
    {
        return Err("semantic members exceed bounded retention ceilings".into());
    }
    Ok(semantic)
}

fn select_bounded_retention_subset(candidates: &[MemberPin]) -> Vec<MemberPin> {
    let mut semantic = candidates
        .iter()
        .filter(|member| is_semantic_member(&member.path))
        .cloned()
        .collect::<Vec<_>>();
    semantic.sort_by(|left, right| left.path.cmp(&right.path));

    let mut chosen = BTreeMap::new();
    let mut total = 0_u64;
    for member in semantic {
        if chosen.len() < RETENTION_PATH_CAP
            && member.size <= RETENTION_MEMBER_CAP
            && total + member.size <= RETENTION_TOTAL_CAP
        {
            total += member.size;
            chosen.insert(member.path.clone(), member);
        }
    }
    let mut rest = candidates
        .iter()
        .filter(|member| !chosen.contains_key(&member.path))
        .cloned()
        .collect::<Vec<_>>();
    rest.sort_by(|left, right| (left.size, &left.path).cmp(&(right.size, &right.path)));
    for member in rest {
        if chosen.len() == RETENTION_PATH_CAP {
            break;
        }
        if member.size <= RETENTION_MEMBER_CAP && total + member.size <= RETENTION_TOTAL_CAP {
            total += member.size;
            chosen.insert(member.path.clone(), member);
        }
    }
    chosen.into_values().collect()
}

fn select_one_pass_retention(members: &[MemberPin], semantic: &[MemberPin]) -> Vec<MemberPin> {
    let mut selected: BTreeMap<_, _> = semantic
        .iter()
        .map(|member| (member.path.clone(), member.clone()))
        .collect();
    let mut total = semantic.iter().map(|member| member.size).sum::<u64>();
    for member in members {
        if selected.len() == RETENTION_PATH_CAP {
            break;
        }
        if !selected.contains_key(&member.path)
            && member.size <= RETENTION_MEMBER_CAP
            && total + member.size <= RETENTION_TOTAL_CAP
        {
            total += member.size;
            selected.insert(member.path.clone(), member.clone());
        }
    }
    selected.into_values().collect()
}

fn select_small_working_set(
    members: &[MemberPin],
    semantic: &[MemberPin],
) -> Result<Vec<MemberPin>> {
    let semantic_paths: BTreeSet<_> = semantic.iter().map(|member| member.path.as_str()).collect();
    let mut others = members
        .iter()
        .filter(|member| {
            member.size > 0
                && member.size <= RETENTION_MEMBER_CAP
                && !semantic_paths.contains(member.path.as_str())
        })
        .cloned()
        .collect::<Vec<_>>();
    others.sort_by(|left, right| (left.size, &left.path).cmp(&(right.size, &right.path)));
    if others.len() < 4 {
        return Err("not enough small ordinary members for repeated_small_lookup".into());
    }
    let mut selected = semantic.to_vec();
    selected.extend(others.into_iter().take(4));
    selected.sort_by(|left, right| left.path.cmp(&right.path));
    if selected.len() > RETENTION_PATH_CAP
        || selected.iter().map(|member| member.size).sum::<u64>() > RETENTION_TOTAL_CAP
    {
        return Err("repeated_small_lookup working set exceeds bounded retention cap".into());
    }
    Ok(selected)
}

fn select_mixed_working_set(
    members: &[MemberPin],
    semantic: &[MemberPin],
) -> Result<Vec<MemberPin>> {
    let semantic_paths: BTreeSet<_> = semantic.iter().map(|member| member.path.as_str()).collect();
    let mut others = members
        .iter()
        .filter(|member| {
            member.size > 0
                && member.size <= MAX_READ_MEMBER_BYTES
                && !semantic_paths.contains(member.path.as_str())
        })
        .cloned()
        .collect::<Vec<_>>();
    others.sort_by(|left, right| (left.size, &left.path).cmp(&(right.size, &right.path)));
    if others.len() < 8 {
        return Err("not enough ordinary members for mixed_size_sequence".into());
    }
    let mut selected = semantic.to_vec();
    selected.extend(others.iter().take(4).cloned());
    selected.extend(others.iter().rev().take(4).cloned());
    selected.sort_by(|left, right| left.path.cmp(&right.path));
    selected.dedup_by(|left, right| left.path == right.path);
    Ok(selected)
}

fn build_inventory_for_root(root: &Path) -> Result<Value> {
    let artifacts: Value = serde_json::from_slice(&fs::read(root.join("artifacts.json"))?)?;
    let mut wheels = Vec::new();
    for artifact in artifacts["artifacts"]
        .as_array()
        .ok_or("artifact list absent")?
    {
        let project = artifact["project"].as_str().ok_or("project absent")?;
        let filename = artifact["filename"].as_str().ok_or("filename absent")?;
        let bytes = source_bytes(&root.join("artifacts").join(filename))?;
        if artifact["sha256"] != stage::hex_sha256(&bytes)
            || artifact["bytes"] != bytes.len() as u64
        {
            return Err(format!("pinned wheel changed: {filename}").into());
        }
        let policy = Policy::default_v1();
        let outcome = apply_with_options(
            Request {
                source: Source::Bytes {
                    path: None,
                    data: &bytes,
                },
                policy: &policy,
                dest: None,
            },
            &options(),
        );
        let archive = outcome
            .verified_archive()
            .ok_or("inventory admission failed")?;
        let members = inventory(archive)?;
        let semantic = select_semantic(&members)?;
        let one_pass_retention = select_one_pass_retention(&members, &semantic);
        let repeated_small = select_small_working_set(&members, &semantic)?;
        let mixed_sequence = select_mixed_working_set(&members, &semantic)?;
        let mixed_retention = select_bounded_retention_subset(&mixed_sequence);
        let large_member_count = mixed_sequence
            .iter()
            .filter(|member| member.size > RETENTION_MEMBER_CAP)
            .count();
        let total_uncomp_bytes: u64 = members.iter().map(|member| member.size).sum();

        wheels.push(json!({
            "project": project,
            "filename": filename,
            "source_bytes": bytes.len(),
            "source_sha256": artifact["sha256"],
            "inventory_sha256": inventory_digest(&members)?,
            "regular_members": members.len(),
            "total_uncomp_bytes": total_uncomp_bytes,
            "expected_artifact_sha256": artifact["expected"]["artifact_sha256"],
            "expected_plan_entries": artifact["expected"]["plan_entries"],
            "workloads": {
                "one_pass_install": {
                    "working_set_count": members.len(),
                    "working_set_bytes": total_uncomp_bytes,
                    "working_set": members,
                    "bounded_retention_paths": one_pass_retention,
                    "bounded_retention_bytes": one_pass_retention.iter().map(|m| m.size).sum::<u64>(),
                },
                "repeated_small_lookup": {
                    "working_set_count": repeated_small.len(),
                    "working_set_bytes": repeated_small.iter().map(|m| m.size).sum::<u64>(),
                    "working_set": repeated_small,
                    "bounded_retention_paths": repeated_small,
                    "bounded_retention_bytes": repeated_small.iter().map(|m| m.size).sum::<u64>(),
                },
                "mixed_size_sequence": {
                    "working_set_count": mixed_sequence.len(),
                    "working_set_bytes": mixed_sequence.iter().map(|m| m.size).sum::<u64>(),
                    "oversized_member_count": large_member_count,
                    "working_set": mixed_sequence,
                    "bounded_retention_paths": mixed_retention,
                    "bounded_retention_bytes": mixed_retention.iter().map(|m| m.size).sum::<u64>(),
                },
            },
        }));
    }
    Ok(json!({
        "schema": "sealr.crossover-map-inventory.v1",
        "bounds": {
            "retention_max_paths": RETENTION_PATH_CAP,
            "retention_max_member_bytes": RETENTION_MEMBER_CAP,
            "retention_max_total_bytes": RETENTION_TOTAL_CAP,
            "batch_max_members": MAX_BATCH_READ_MEMBERS,
            "batch_max_total_bytes": MAX_BATCH_READ_TOTAL_BYTES,
        },
        "wheels": wheels,
    }))
}

fn validate_retention_pins(arm: &str, pins: &[MemberPin]) -> Result<Option<RetentionPlan>> {
    if arm != "bounded_retention" {
        if !pins.is_empty() {
            return Err("non-retention arm must not request retention paths".into());
        }
        return Ok(None);
    }
    if pins.len() > RETENTION_PATH_CAP {
        return Err("bounded_retention exceeds 64-path ceiling".into());
    }
    let mut seen = BTreeSet::new();
    let mut total = 0_u64;
    let mut plan = RetentionPlan::new(RETENTION_MEMBER_CAP, RETENTION_TOTAL_CAP);
    for pin in pins {
        if !seen.insert(&pin.path) {
            return Err("bounded_retention contains a duplicate path".into());
        }
        if pin.size > RETENTION_MEMBER_CAP {
            return Err("bounded_retention member exceeds 256 KiB cap".into());
        }
        total = total
            .checked_add(pin.size)
            .ok_or("bounded_retention total overflowed")?;
        if total > RETENTION_TOTAL_CAP {
            return Err("bounded_retention total exceeds 1 MiB cap".into());
        }
        plan.add_path(&pin.path)?;
    }
    Ok(Some(plan))
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new().create_new(true).write(true).open(path)?;
    file.write_all(bytes)?;
    file.flush()?;
    Ok(())
}

fn peak_rss_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmHWM:") {
                    if let Some(kb) = rest
                        .split_whitespace()
                        .next()
                        .and_then(|value| value.parse::<u64>().ok())
                    {
                        return kb.saturating_mul(1024);
                    }
                }
            }
        }
        let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
        let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) };
        if rc == 0 {
            let usage = unsafe { usage.assume_init() };
            if usage.ru_maxrss > 0 {
                return (usage.ru_maxrss as u64).saturating_mul(1024);
            }
        }
        0
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

fn read_sequence_pass(
    archive: &VerifiedArchive,
    arm: &str,
    order: &[String],
    by_path: &BTreeMap<&str, &MemberPin>,
    pass: usize,
) -> Result<(f64, f64, Vec<Value>)> {
    let mut payload_seconds = 0.0_f64;
    let mut digest_seconds = 0.0_f64;
    let mut records = Vec::with_capacity(order.len());

    if arm == "individual_reads" {
        for (position, path) in order.iter().enumerate() {
            let pin = *by_path
                .get(path.as_str())
                .ok_or("ordered member missing from working set")?;
            let started = Instant::now();
            let bytes = archive.read_member(path, MAX_READ_MEMBER_BYTES)?;
            let read_elapsed = started.elapsed().as_secs_f64();
            payload_seconds += read_elapsed;
            let digest_started = Instant::now();
            let digest = stage::hex_sha256(&bytes);
            if bytes.len() as u64 != pin.size || digest != pin.sha256 {
                return Err(format!("member parity mismatch for {path}").into());
            }
            digest_seconds += digest_started.elapsed().as_secs_f64();
            records.push(json!({
                "pass": pass,
                "position": position,
                "path": path,
                "size": bytes.len(),
                "sha256": digest,
                "retention_status": format!("{:?}", archive.retention_status(path)),
            }));
        }
        return Ok((payload_seconds, digest_seconds, records));
    }

    // Both supported_batch and bounded_retention use read_members_batch in
    // bounded chunks (up to 64 members / 63 MiB). For bounded_retention,
    // Sealr satisfies retained paths directly from capability memory and
    // batches any remaining unretained paths in one backend pass.
    let mut start = 0;
    while start < order.len() {
        let mut end = start;
        let mut chunk_bytes = 0_u64;
        let mut seen = BTreeSet::new();
        while end < order.len() && end - start < MAX_BATCH_READ_MEMBERS {
            let path = order[end].as_str();
            if !seen.insert(path) {
                break;
            }
            let pin = *by_path
                .get(path)
                .ok_or("ordered member missing from working set")?;
            let next_bytes = chunk_bytes
                .checked_add(pin.size)
                .ok_or("batch total overflow")?;
            if next_bytes > MAX_BATCH_READ_TOTAL_BYTES && end > start {
                break;
            }
            chunk_bytes = next_bytes;
            end += 1;
        }
        let batch_paths: Vec<&str> = order[start..end].iter().map(String::as_str).collect();
        let started = Instant::now();
        let batch_data =
            archive.read_members_batch(&batch_paths, MAX_READ_MEMBER_BYTES, chunk_bytes.max(1))?;
        payload_seconds += started.elapsed().as_secs_f64();
        if batch_data.len() != batch_paths.len() {
            return Err("batch read returned mismatched member count".into());
        }
        let digest_started = Instant::now();
        for (offset, (path, bytes)) in batch_paths.iter().zip(batch_data).enumerate() {
            let pin = *by_path.get(path).ok_or("batch member pin absent")?;
            let digest = stage::hex_sha256(&bytes);
            if bytes.len() as u64 != pin.size || digest != pin.sha256 {
                return Err(format!("member parity mismatch for {path}").into());
            }
            records.push(json!({
                "pass": pass,
                "position": start + offset,
                "path": path,
                "size": bytes.len(),
                "sha256": digest,
                "retention_status": format!("{:?}", archive.retention_status(path)),
            }));
        }
        digest_seconds += digest_started.elapsed().as_secs_f64();
        start = end;
    }

    Ok((payload_seconds, digest_seconds, records))
}

fn record_hash(record: &RecordBinding) -> Result<String> {
    let Some(value) = record.sha256.as_deref() else {
        return Ok(String::new());
    };
    if value.len() != 64 {
        return Err("RECORD SHA-256 length invalid".into());
    }
    let mut digest = [0_u8; 32];
    for (index, pair) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        digest[index] = u8::from_str_radix(std::str::from_utf8(pair)?, 16)?;
    }
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut output = String::new();
    for chunk in digest.chunks(3) {
        let value = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        output.push(ALPHABET[((value >> 18) & 63) as usize] as char);
        output.push(ALPHABET[((value >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            output.push(ALPHABET[((value >> 6) & 63) as usize] as char);
        }
        if chunk.len() > 2 {
            output.push(ALPHABET[(value & 63) as usize] as char);
        }
    }
    Ok(format!("sha256={output}"))
}

fn scheme_name(scheme: &InstallScheme) -> Result<&'static str> {
    match scheme {
        InstallScheme::Purelib => Ok("purelib"),
        InstallScheme::Platlib => Ok("platlib"),
        InstallScheme::Scripts => Ok("scripts"),
        InstallScheme::Headers => Ok("headers"),
        InstallScheme::Data => Ok("data"),
        _ => Err("unsupported install scheme".into()),
    }
}

fn parse_scheme(value: &str) -> Result<InstallScheme> {
    match value {
        "purelib" => Ok(InstallScheme::Purelib),
        "platlib" => Ok(InstallScheme::Platlib),
        "scripts" => Ok(InstallScheme::Scripts),
        "headers" => Ok(InstallScheme::Headers),
        "data" => Ok(InstallScheme::Data),
        _ => Err(format!("unknown install scheme: {value}").into()),
    }
}

fn expected_executable(disposition: &ExecutableDisposition) -> Result<bool> {
    match disposition {
        ExecutableDisposition::NotExecutable => Ok(false),
        ExecutableDisposition::SourceExecutable | ExecutableDisposition::GeneratedWrapper => {
            Ok(true)
        }
        _ => Err("unsupported executable disposition".into()),
    }
}

fn enumerate_installed_tree(root: &Path) -> Result<Vec<stage::InstalledFile>> {
    let mut outputs = Vec::new();
    for scheme in ["purelib", "platlib", "scripts", "headers", "data"] {
        let scheme_root = root.join(scheme);
        let mut pending = vec![scheme_root.clone()];
        while let Some(dir) = pending.pop() {
            for entry in fs::read_dir(&dir)? {
                let entry = entry?;
                let path = entry.path();
                let metadata = fs::symlink_metadata(&path)?;
                if metadata.file_type().is_symlink() {
                    return Err("installed output contains symlink".into());
                }
                if metadata.is_dir() {
                    pending.push(path);
                    continue;
                }
                if !metadata.is_file() {
                    return Err("installed output contains non-file".into());
                }
                let relative = path
                    .strip_prefix(&scheme_root)?
                    .to_str()
                    .ok_or("non-UTF-8 installed path")?
                    .replace('\\', "/");
                let bytes = fs::read(&path)?;
                #[cfg(unix)]
                let executable = {
                    use std::os::unix::fs::PermissionsExt;
                    metadata.permissions().mode() & 0o111 != 0
                };
                #[cfg(not(unix))]
                let executable = false;
                outputs.push(stage::InstalledFile {
                    scheme: scheme.to_owned(),
                    relative_path: relative,
                    sha256: stage::hex_sha256(&bytes),
                    size: metadata.len(),
                    executable,
                });
            }
        }
    }
    outputs.sort();
    Ok(outputs)
}

#[allow(clippy::too_many_arguments)]
fn stage_and_install_one_pass(
    private: &stage::PrivateRoot,
    archive: &VerifiedArchive,
    artifact: &WheelArtifactIR,
    plan: &WheelInstallPlan,
    identities: &WheelIdentities,
    receipt_sha256: &str,
    arm: &str,
    installer_root: &Path,
    output_root: &Path,
) -> Result<(f64, String, String, usize)> {
    for entry in plan.entries() {
        scheme_name(&entry.scheme)?;
        expected_executable(&entry.executable)?;
        match &entry.transform {
            InstallTransform::Copy
            | InstallTransform::RewritePythonShebang
            | InstallTransform::GenerateConsoleWrapper
            | InstallTransform::GenerateGuiWrapper => {}
            _ => return Err("unsupported install transform".into()),
        }
    }
    let members_root = private.path().join("members");
    fs::create_dir(&members_root)?;

    let records: BTreeMap<&str, &RecordBinding> = artifact
        .record
        .iter()
        .map(|record| (record.path.as_str(), record))
        .collect();
    let record_path = format!("{}/RECORD", artifact.dist_info_root);
    let signature_paths = [format!("{record_path}.jws"), format!("{record_path}.p7s")];

    let mut total = 0_u64;
    let mut preflight = Vec::new();
    for (index, member) in archive.members().iter().enumerate() {
        if matches!(member.kind, MemberKind::Directory) {
            continue;
        }
        let size = member.actual_uncomp_size.ok_or("member size absent")?;
        if size > MAX_READ_MEMBER_BYTES {
            return Err("member exceeds read cap".into());
        }
        total = total.checked_add(size).ok_or("total overflow")?;
        if total > MAX_ONE_PASS_TOTAL_BYTES {
            return Err("total exceeds one-pass cap".into());
        }
        let digest = member.content_sha256.as_deref().ok_or("digest absent")?;
        let record = records.get(member.canonical_path.as_str()).copied();
        if record.is_none()
            && !signature_paths
                .iter()
                .any(|sig| sig == &member.canonical_path)
        {
            return Err("member absent from RECORD".into());
        }
        preflight.push((index, member, size, digest.to_owned(), record));
    }

    let payload_started = Instant::now();
    let mut members = Vec::with_capacity(preflight.len());
    if arm == "individual_reads" {
        for (index, member, size, digest, record) in &preflight {
            let bytes = archive.read_member(&member.canonical_path, MAX_READ_MEMBER_BYTES)?;
            if bytes.len() as u64 != *size || stage::hex_sha256(&bytes) != *digest {
                return Err("one-pass individual read parity mismatch".into());
            }
            let blob = format!("{index:06}.bin");
            write_new(&members_root.join(&blob), &bytes)?;
            let (rec_hash, rec_size) = match record {
                Some(rec) => (
                    record_hash(rec)?,
                    rec.size.map_or_else(String::new, |v| v.to_string()),
                ),
                None => (String::new(), String::new()),
            };
            members.push(HandoffMember {
                index: *index,
                path: member.canonical_path.clone(),
                blob,
                sha256: digest.clone(),
                size: *size,
                record_hash: rec_hash,
                record_size: rec_size,
                executable: member
                    .container_facts()
                    .ok_or("container facts absent")?
                    .unix_regular_executable(),
            });
        }
    } else {
        let mut start = 0;
        while start < preflight.len() {
            let mut end = start;
            let mut batch_total = 0_u64;
            while end < preflight.len() && end - start < MAX_BATCH_READ_MEMBERS {
                let next_total = batch_total
                    .checked_add(preflight[end].2)
                    .ok_or("batch total overflow")?;
                if next_total > MAX_BATCH_READ_TOTAL_BYTES {
                    break;
                }
                batch_total = next_total;
                end += 1;
            }
            let chunk = &preflight[start..end];
            let batch_paths: Vec<&str> = chunk
                .iter()
                .map(|(_, member, _, _, _)| member.canonical_path.as_str())
                .collect();
            let batch_bytes = archive.read_members_batch(
                &batch_paths,
                MAX_READ_MEMBER_BYTES,
                batch_total.max(1),
            )?;
            if batch_bytes.len() != chunk.len() {
                return Err("one-pass batch read returned mismatched member count".into());
            }
            for ((index, member, size, digest, record), bytes) in chunk.iter().zip(batch_bytes) {
                if bytes.len() as u64 != *size || stage::hex_sha256(&bytes) != *digest {
                    return Err("one-pass batch read parity mismatch".into());
                }
                let blob = format!("{index:06}.bin");
                write_new(&members_root.join(&blob), &bytes)?;
                let (rec_hash, rec_size) = match record {
                    Some(rec) => (
                        record_hash(rec)?,
                        rec.size.map_or_else(String::new, |v| v.to_string()),
                    ),
                    None => (String::new(), String::new()),
                };
                members.push(HandoffMember {
                    index: *index,
                    path: member.canonical_path.clone(),
                    blob,
                    sha256: digest.clone(),
                    size: *size,
                    record_hash: rec_hash,
                    record_size: rec_size,
                    executable: member
                        .container_facts()
                        .ok_or("container facts absent")?
                        .unix_regular_executable(),
                });
            }
            start = end;
        }
    }

    let effective_data_dir = artifact.data_root.clone().unwrap_or_else(|| {
        format!(
            "{}-{}.data",
            artifact.filename.normalized_distribution, artifact.filename.normalized_version
        )
    });
    let manifest = HandoffManifest {
        schema: MANIFEST_SCHEMA,
        adapter: ADAPTER_ID,
        installer_version: stage::INSTALLER_VERSION,
        installer_wheel_sha256: stage::INSTALLER_WHEEL_SHA256,
        canonical_receipt_sha256: receipt_sha256,
        artifact_sha256: &identities.artifact_sha256,
        install_plan_sha256: &identities.install_plan_sha256,
        distribution: &artifact.filename.distribution,
        version: &artifact.filename.version,
        dist_info_dir: &artifact.dist_info_root,
        data_dir: &effective_data_dir,
        interpreter: stage::PYTHON_INTERPRETER,
        target_model: stage::TARGET_MODEL,
        installer_policy: stage::INSTALLER_POLICY,
        members,
    };
    let mut manifest_bytes = serde_json::to_vec(&manifest)?;
    manifest_bytes.push(b'\n');
    if manifest_bytes.len() > MAX_MANIFEST_BYTES {
        return Err("handoff manifest exceeds limit".into());
    }
    let manifest_sha256 = stage::hex_sha256(&manifest_bytes);
    let manifest_path = private.path().join("manifest.json");
    write_new(&manifest_path, &manifest_bytes)?;

    let bridge_path = private.path().join("wheel_source.py");
    write_new(
        &bridge_path,
        include_bytes!("../../handoff/wheel_source.py"),
    )?;
    let report_path = private.path().join("bridge-report.json");

    let mut command = Command::new(stage::PYTHON_INTERPRETER);
    stage::configure_process_group(&mut command);
    let mut child = command
        .arg("-I")
        .arg(&bridge_path)
        .arg(&manifest_path)
        .arg(&manifest_sha256)
        .arg(receipt_sha256)
        .arg(installer_root)
        .arg(output_root)
        .arg(&report_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()?;
    if !stage::wait_for_child(&mut child, "WheelSource bridge")?.success() {
        return Err("WheelSource bridge failed".into());
    }
    let payload_seconds = payload_started.elapsed().as_secs_f64();

    let report_meta = fs::symlink_metadata(&report_path)?;
    if report_meta.file_type().is_symlink()
        || !report_meta.is_file()
        || report_meta.len() > MAX_REPORT_BYTES
    {
        return Err("bridge report is not a bounded regular file".into());
    }
    let report: BridgeReport = serde_json::from_slice(&fs::read(&report_path)?)?;
    if report.schema != REPORT_SCHEMA
        || report.adapter != ADAPTER_ID
        || report.installer_version != stage::INSTALLER_VERSION
        || report.manifest_sha256 != manifest_sha256
        || report.canonical_receipt_sha256 != receipt_sha256
        || report.wheel_open_audit != "enforced"
        || report.repeatable_member_reads != preflight.len()
    {
        return Err("bridge report disagrees with handoff contract".into());
    }
    let mut reported = report.installed_files;
    reported.sort();
    let observed = enumerate_installed_tree(output_root)?;
    if observed != reported {
        return Err("independent installed-tree enumeration disagrees with bridge report".into());
    }
    let outputs = observed
        .iter()
        .map(|file| {
            Ok(RealizedOutput::new(
                parse_scheme(&file.scheme)?,
                file.relative_path.clone(),
                file.sha256.clone(),
                file.size,
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    let realization_sha256 =
        realize_identity(plan, stage::TARGET_MODEL, stage::INSTALLER_POLICY, &outputs)?;
    let tree_json: Vec<Value> = observed
        .iter()
        .map(|file| {
            json!({
                "scheme": file.scheme,
                "relative_path": file.relative_path,
                "sha256": file.sha256,
                "size": file.size,
                "executable": file.executable,
            })
        })
        .collect();
    let installed_tree_sha256 = stage::hex_sha256(&serde_json::to_vec(&tree_json)?);
    Ok((
        payload_seconds,
        realization_sha256,
        installed_tree_sha256,
        observed.len(),
    ))
}

fn consume(config: RunConfig) -> Result<Value> {
    if !cfg!(target_os = "linux") {
        return Err("supervised crossover-map probe requires Linux".into());
    }
    if !matches!(
        config.arm.as_str(),
        "individual_reads" | "supported_batch" | "bounded_retention"
    ) {
        return Err("unknown crossover-map arm".into());
    }
    if !matches!(
        config.workload.as_str(),
        "one_pass_install" | "repeated_small_lookup" | "mixed_size_sequence"
    ) {
        return Err("unknown crossover-map workload".into());
    }
    if config.reuse_count == 0 {
        return Err("reuse_count must be positive".into());
    }
    let retention_plan = validate_retention_pins(&config.arm, &config.retention_paths)?;

    let hash_started = Instant::now();
    let bytes = source_bytes(&config.wheel)?;
    if bytes.len() as u64 != config.source_bytes
        || stage::hex_sha256(&bytes) != config.source_sha256
    {
        return Err("private source differs from the pinned wheel".into());
    }
    drop(bytes);
    let source_hashing_seconds = hash_started.elapsed().as_secs_f64();

    let worker_started = Instant::now();
    let worker = LinuxWorker::load_from_manifest(&config.worker_manifest)?;
    let worker_setup_seconds = worker_started.elapsed().as_secs_f64();

    let policy = Policy::default_v1();
    let selected_options = if let Some(plan) = retention_plan {
        options().with_retention(plan)
    } else {
        options()
    };

    let admission_started = Instant::now();
    let outcome = apply_supervised(
        Request {
            source: Source::Path(&config.wheel),
            policy: &policy,
            dest: None,
        },
        &selected_options,
        &worker,
    )?;
    let admission_seconds = admission_started.elapsed().as_secs_f64();
    if outcome.rejected() {
        return Err("supervised admission rejected the pinned wheel".into());
    }

    let evidence_started = Instant::now();
    let canonical = outcome
        .canonical_evidence()
        .map_err(|finding| finding.detail)?;
    let private = stage::PrivateRoot::create()?;
    let view_path = private.path().join("view.json");
    let receipt_path = private.path().join("receipt.json");
    write_new(&view_path, &canonical.view_bytes)?;
    write_new(&receipt_path, &canonical.receipt_bytes)?;
    let mut command = Command::new(&config.verifier);
    stage::configure_process_group(&mut command);
    let mut child = command
        .arg("evidence")
        .arg("--view")
        .arg(&view_path)
        .arg("--receipt")
        .arg(&receipt_path)
        .arg("--source")
        .arg(&config.wheel)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()?;
    if !stage::wait_for_child(&mut child, "independent evidence verifier")?.success() {
        return Err("independent evidence verification failed".into());
    }
    fs::remove_file(&config.wheel)?;
    if fs::symlink_metadata(&config.wheel).is_ok() {
        return Err("private source remained accessible after deletion".into());
    }
    let evidence_verification_seconds = evidence_started.elapsed().as_secs_f64();

    let plan_started = Instant::now();
    let archive = outcome
        .into_verified_archive()
        .ok_or("verified capability absent")?;
    let members = inventory(&archive)?;
    if inventory_digest(&members)? != config.inventory_sha256 {
        return Err("verified inventory digest changed".into());
    }
    let expected_retained: u64 = if config.arm == "bounded_retention" {
        config.retention_paths.iter().map(|pin| pin.size).sum()
    } else {
        0
    };
    if archive.retained_bytes() != expected_retained {
        return Err("retained byte count differs from pinned retention plan".into());
    }
    for pin in &config.retention_paths {
        if archive.retained_member(&pin.path).is_none() {
            return Err(format!("requested path was not retained: {}", pin.path).into());
        }
    }
    let filename = config
        .wheel
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("invalid wheel filename")?;
    let WheelEvaluation::Admitted {
        artifact,
        plan,
        identities,
        ..
    } = evaluate_wheel(filename, &archive, WheelLimits::default())
    else {
        return Err("wheel evaluation was not admitted".into());
    };
    let plan_validation_seconds = plan_started.elapsed().as_secs_f64();

    let by_path: BTreeMap<&str, &MemberPin> = config
        .working_set
        .iter()
        .map(|pin| (pin.path.as_str(), pin))
        .collect();

    let mut payload_work_seconds = 0.0_f64;
    let mut digest_check_seconds = 0.0_f64;
    let mut member_records = Vec::new();
    let mut realization_sha256: Option<String> = None;
    let mut installed_tree_sha256: Option<String> = None;
    let mut installed_file_count: Option<usize> = None;

    if config.workload == "one_pass_install"
        && let (Some(installer_root), Some(output_root)) = (
            config.installer_root.as_deref(),
            config.output_root.as_deref(),
        )
    {
        let (elapsed, realization, tree_digest, count) = stage_and_install_one_pass(
            &private,
            &archive,
            &artifact,
            &plan,
            &identities,
            &canonical.receipt_digest,
            &config.arm,
            installer_root,
            output_root,
        )?;
        payload_work_seconds = elapsed;
        realization_sha256 = Some(realization);
        installed_tree_sha256 = Some(tree_digest);
        installed_file_count = Some(count);
    } else {
        for pass in 0..config.reuse_count {
            if fs::symlink_metadata(&config.wheel).is_ok() {
                return Err("source pathname reappeared before member consumption".into());
            }
            let (pass_payload, pass_digest, pass_records) =
                read_sequence_pass(&archive, &config.arm, &config.order, &by_path, pass)?;
            payload_work_seconds += pass_payload;
            digest_check_seconds += pass_digest;
            member_records.extend(pass_records);
        }
    }

    let member_hashes_sha256 = if !member_records.is_empty() {
        stage::hex_sha256(&serde_json::to_vec(&member_records)?)
    } else {
        installed_tree_sha256
            .clone()
            .unwrap_or_else(|| config.inventory_sha256.clone())
    };
    let retained_bytes = archive.retained_bytes();
    let retained_paths = config.retention_paths.len();
    let rss_before_cleanup = peak_rss_bytes();

    let cleanup_started = Instant::now();
    drop(archive);
    drop(private);
    if fs::symlink_metadata(&config.wheel).is_ok() {
        return Err("source pathname reappeared during cleanup".into());
    }
    let cleanup_seconds = cleanup_started.elapsed().as_secs_f64();
    let rss_after_cleanup = peak_rss_bytes();

    Ok(json!({
        "schema": "sealr.crossover-map-case.v1",
        "project": config.project,
        "workload": config.workload,
        "arm": config.arm,
        "reuse_count": config.reuse_count,
        "retained_paths": retained_paths,
        "retained_bytes": retained_bytes,
        "peak_rss_bytes": rss_before_cleanup.max(rss_after_cleanup),
        "admission_boundary": {
            "source_deleted_before_evaluation": true,
            "source_deleted_before_member_consumption": true,
            "independent_evidence_verified": true,
            "caller_source_preserved": true,
        },
        "identities": {
            "source_sha256": identities.source_sha256,
            "archive_tree_sha256": identities.archive_tree_sha256,
            "artifact_sha256": identities.artifact_sha256,
            "install_plan_sha256": identities.install_plan_sha256,
            "canonical_view_sha256": canonical.view_digest,
            "canonical_receipt_sha256": canonical.receipt_digest,
            "realization_sha256": realization_sha256,
        },
        "member_parity_ok": true,
        "member_reads_observed": member_records.len(),
        "member_hashes_sha256": member_hashes_sha256,
        "installed_tree_sha256": installed_tree_sha256,
        "installed_file_count": installed_file_count,
        "phases": {
            "worker_setup_seconds": worker_setup_seconds,
            "source_hashing_seconds": source_hashing_seconds,
            "admission_seconds": admission_seconds,
            "evidence_verification_seconds": evidence_verification_seconds,
            "plan_validation_seconds": plan_validation_seconds,
            "payload_work_seconds": payload_work_seconds,
            "cleanup_seconds": cleanup_seconds,
        },
        "digest_check_seconds": digest_check_seconds,
    }))
}

fn main() -> Result<()> {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    if args.len() != 2 {
        return Err("usage: crossover-map-probe inventory ROOT | run CONFIG.json".into());
    }
    let report = if args[0] == "inventory" {
        build_inventory_for_root(Path::new(&args[1]))?
    } else if args[0] == "run" {
        consume(serde_json::from_slice(&fs::read(&args[1])?)?)?
    } else {
        return Err("unknown crossover-map-probe command".into());
    };
    println!("{}", serde_json::to_string(&report)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inventory_covers_all_three_pinned_wheels_within_retention_bounds() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let report = build_inventory_for_root(&root).expect("pinned wheels inventory succeeds");
        assert_eq!(report["schema"], "sealr.crossover-map-inventory.v1");
        let wheels = report["wheels"].as_array().expect("wheels array present");
        assert_eq!(wheels.len(), 3);
        let projects: Vec<&str> = wheels
            .iter()
            .map(|item| item["project"].as_str().unwrap())
            .collect();
        assert_eq!(projects, vec!["deepr", "primr", "recon"]);
        for wheel in wheels {
            for workload in [
                "one_pass_install",
                "repeated_small_lookup",
                "mixed_size_sequence",
            ] {
                let entry = &wheel["workloads"][workload];
                let retained = entry["bounded_retention_paths"]
                    .as_array()
                    .expect("bounded retention paths present");
                assert!(retained.len() <= RETENTION_PATH_CAP);
                let total: u64 = retained
                    .iter()
                    .map(|pin| {
                        let size = pin["size"].as_u64().unwrap();
                        assert!(size <= RETENTION_MEMBER_CAP);
                        size
                    })
                    .sum();
                assert!(total <= RETENTION_TOTAL_CAP);
                assert_eq!(total, entry["bounded_retention_bytes"].as_u64().unwrap());
            }
        }
    }

    #[test]
    fn validate_retention_pins_rejects_limit_breaches() {
        let oversized = vec![MemberPin {
            path: "a.bin".to_owned(),
            size: RETENTION_MEMBER_CAP + 1,
            sha256: "a".repeat(64),
        }];
        assert!(validate_retention_pins("bounded_retention", &oversized).is_err());
        assert!(validate_retention_pins("supported_batch", &oversized).is_err());

        let too_many: Vec<MemberPin> = (0..=RETENTION_PATH_CAP)
            .map(|index| MemberPin {
                path: format!("m/{index}.txt"),
                size: 16,
                sha256: "b".repeat(64),
            })
            .collect();
        assert!(validate_retention_pins("bounded_retention", &too_many).is_err());
    }
}
