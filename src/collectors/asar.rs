//! Strictly read-only local Electron `.asar` archive scanner (`app.asar` & `ion-dist.asar`).
//!
//! Counts baked-in system-prompt, runtime-reminder, and telemetry/tracker markers plus
//! prompt/policy filenames — never dumps full proprietary prompt bodies.

use serde_json::Value;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::Instant;
use thread_bell_core::injections::{AsarArchiveReport, AsarMarkerHit};
use thread_bell_core::model::Provider;

const MARKERS: [(&str, &str); 16] = [
    ("systemPrompt", "system_prompt"),
    ("appendSystemPrompt", "system_prompt"),
    ("system-reminder", "runtime_reminder"),
    ("ip_reminder", "runtime_reminder"),
    ("critical_system_reminder", "runtime_reminder"),
    ("auto_mode_rules", "runtime_reminder"),
    ("reminders", "runtime_reminder"),
    ("permissions instructions", "runtime_reminder"),
    ("environment_context", "runtime_reminder"),
    ("collaboration_mode", "runtime_reminder"),
    ("thinking_drop", "runtime_reminder"),
    ("safety_buffering", "runtime_reminder"),
    ("s-cdn.anthropic.com", "tracker"),
    ("umber-finch", "tracker"),
    ("glistening_summit", "tracker"),
    ("SendBrowserReport", "tracker"),
];

const CHUNK_BYTES: usize = 2 * 1024 * 1024;
const OVERLAP_BYTES: usize = 32;

struct Candidate {
    provider: Option<Provider>,
    app_name: String,
    app_version: Option<String>,
    path: PathBuf,
}

pub fn scan_local_archives() -> Vec<AsarArchiveReport> {
    let mut reports = Vec::new();
    for cand in discover_candidates() {
        if let Some(rep) =
            scan_asar_file(&cand.path, cand.provider, cand.app_name, cand.app_version)
        {
            reports.push(rep);
        }
    }
    reports
}

fn discover_candidates() -> Vec<Candidate> {
    let mut out: Vec<Candidate> = Vec::new();
    #[cfg(windows)]
    {
        if let Some(local_app) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
            let ag = local_app.join("Programs/Antigravity/resources/app.asar");
            if ag.exists() {
                out.push(Candidate {
                    provider: Some(Provider::Antigravity),
                    app_name: "Antigravity Desktop".into(),
                    app_version: None,
                    path: ag,
                });
            }
            let codex = local_app.join("Programs/Codex/resources/app.asar");
            if codex.exists() {
                out.push(Candidate {
                    provider: Some(Provider::Codex),
                    app_name: "Codex Desktop".into(),
                    app_version: None,
                    path: codex,
                });
            }
            let claude_root = local_app.join("AnthropicClaude");
            if let Ok(entries) = std::fs::read_dir(&claude_root) {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().to_string();
                    if name.starts_with("app-") {
                        let ver = name.strip_prefix("app-").map(str::to_string);
                        for asar_name in ["app.asar", "ion-dist.asar"] {
                            let p = entry.path().join("resources").join(asar_name);
                            if p.exists() {
                                out.push(Candidate {
                                    provider: Some(Provider::Claude),
                                    app_name: "Claude Desktop".into(),
                                    app_version: ver.clone(),
                                    path: p,
                                });
                            }
                        }
                    }
                }
            }
        }
        // Discover MSIX/Store installs (`Claude`, `OpenAI.Codex`) without flashing a console window.
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let ps = "Get-AppxPackage | Where-Object { $_.Name -match '^(Claude|OpenAI\\.Codex)$' } | ForEach-Object { $_.Name + '|' + $_.Version + '|' + $_.InstallLocation }";
        if let Ok(output) = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", ps])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            && output.status.success()
        {
            let text = String::from_utf8_lossy(&output.stdout);
            for line in text.lines() {
                let parts: Vec<&str> = line.trim().splitn(3, '|').collect();
                if parts.len() != 3 || parts[2].is_empty() {
                    continue;
                }
                let (pkg, ver, loc) = (parts[0], parts[1], PathBuf::from(parts[2]));
                let (provider, app_name) = if pkg.eq_ignore_ascii_case("Claude") {
                    (Some(Provider::Claude), "Claude Desktop".to_string())
                } else {
                    (Some(Provider::Codex), "Codex Desktop".to_string())
                };
                for asar_name in ["app.asar", "ion-dist.asar"] {
                    let p = loc.join("app").join("resources").join(asar_name);
                    if p.exists() && !out.iter().any(|c: &Candidate| c.path == p) {
                        out.push(Candidate {
                            provider,
                            app_name: app_name.clone(),
                            app_version: Some(ver.to_string()),
                            path: p,
                        });
                    }
                }
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        let mut bases = vec![PathBuf::from("/Applications")];
        if let Some(h) = crate::platform::home_dir() {
            bases.push(h.join("Applications"));
        }
        for base in bases {
            for (app_dir, provider, app_name) in [
                ("Claude.app", Provider::Claude, "Claude Desktop"),
                ("Codex.app", Provider::Codex, "Codex Desktop"),
                (
                    "Antigravity.app",
                    Provider::Antigravity,
                    "Antigravity Desktop",
                ),
            ] {
                for asar_name in ["app.asar", "ion-dist.asar"] {
                    let p = base
                        .join(app_dir)
                        .join("Contents/Resources")
                        .join(asar_name);
                    if p.exists() && !out.iter().any(|c: &Candidate| c.path == p) {
                        out.push(Candidate {
                            provider: Some(provider),
                            app_name: app_name.into(),
                            app_version: None,
                            path: p,
                        });
                    }
                }
            }
        }
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        for (p_str, provider, app_name) in [
            (
                "/opt/Claude/resources/app.asar",
                Provider::Claude,
                "Claude Desktop",
            ),
            (
                "/opt/Claude/resources/ion-dist.asar",
                Provider::Claude,
                "Claude Desktop",
            ),
            (
                "/usr/lib/claude/app.asar",
                Provider::Claude,
                "Claude Desktop",
            ),
        ] {
            let p = PathBuf::from(p_str);
            if p.exists() {
                out.push(Candidate {
                    provider: Some(provider),
                    app_name: app_name.into(),
                    app_version: None,
                    path: p,
                });
            }
        }
    }
    out
}

fn walk_asar_index(node: &Value, prefix: &str, file_count: &mut usize, policy: &mut Vec<String>) {
    let Some(files) = node.get("files").and_then(Value::as_object) else {
        return;
    };
    for (name, val) in files {
        let full = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        if val.get("files").is_some() {
            walk_asar_index(val, &full, file_count, policy);
        } else {
            *file_count += 1;
            let lower = full.to_ascii_lowercase();
            if policy.len() < 12
                && (lower.contains("prompt")
                    || lower.contains("remind")
                    || lower.contains("policy")
                    || lower.contains("safety")
                    || lower.contains("guard")
                    || lower.contains("sift")
                    || lower.contains("finch")
                    || lower.contains("summit"))
            {
                policy.push(full);
            }
        }
    }
}

fn count_subslice(haystack: &[u8], needle: &[u8]) -> u64 {
    if needle.is_empty() || haystack.len() < needle.len() {
        return 0;
    }
    let first = needle[0];
    let mut count = 0u64;
    let mut i = 0usize;
    let limit = haystack.len() - needle.len();
    while i <= limit {
        if haystack[i] == first && &haystack[i..i + needle.len()] == needle {
            count += 1;
            i += needle.len();
        } else {
            i += 1;
        }
    }
    count
}

pub fn scan_asar_file(
    path: &Path,
    provider: Option<Provider>,
    app_name: String,
    app_version: Option<String>,
) -> Option<AsarArchiveReport> {
    let started = Instant::now();
    let meta = std::fs::metadata(path).ok()?;
    let size_bytes = meta.len();
    let mut f = File::open(path).ok()?;

    let mut hdr = [0u8; 16];
    f.read_exact(&mut hdr).ok()?;
    let json_len = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) as usize;
    let mut file_count = 0usize;
    let mut policy_files = Vec::new();
    if json_len > 0 && json_len < 50_000_000 {
        let mut json_buf = vec![0u8; json_len];
        if f.read_exact(&mut json_buf).is_ok()
            && let Ok(index) = serde_json::from_slice::<Value>(&json_buf)
        {
            walk_asar_index(&index, "", &mut file_count, &mut policy_files);
        }
    }

    let _ = f.seek(SeekFrom::Start(0));
    let mut counts = [0u64; MARKERS.len()];
    let mut buf = vec![0u8; CHUNK_BYTES + OVERLAP_BYTES];
    let mut carry = 0usize;
    loop {
        let n = f.read(&mut buf[carry..carry + CHUNK_BYTES]).unwrap_or(0);
        if n == 0 {
            break;
        }
        let end = carry + n;
        let window = &buf[..end];
        for (idx, (marker, _)) in MARKERS.iter().enumerate() {
            let needle = marker.as_bytes();
            let hits = count_subslice(window, needle);
            counts[idx] += hits;
        }
        if n < CHUNK_BYTES {
            break;
        }
        let new_carry = end.min(OVERLAP_BYTES);
        buf.copy_within(end - new_carry..end, 0);
        carry = new_carry;
    }

    let mut markers = Vec::new();
    let mut sys_refs = 0u64;
    let mut rem_refs = 0u64;
    let mut trk_refs = 0u64;
    for (idx, (marker, cat)) in MARKERS.iter().enumerate() {
        let cnt = counts[idx];
        if cnt == 0 {
            continue;
        }
        match *cat {
            "system_prompt" => sys_refs += cnt,
            "runtime_reminder" => rem_refs += cnt,
            "tracker" => trk_refs += cnt,
            _ => {}
        }
        markers.push(AsarMarkerHit {
            marker: (*marker).to_string(),
            category: (*cat).to_string(),
            count: cnt,
        });
    }
    markers.sort_by_key(|m| std::cmp::Reverse(m.count));

    let archive_name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "app.asar".into());

    Some(AsarArchiveReport {
        provider,
        app_name,
        app_version,
        archive_name,
        path: path.to_string_lossy().to_string(),
        size_bytes,
        file_count,
        scan_ms: started.elapsed().as_millis() as u64,
        system_prompt_refs: sys_refs,
        runtime_reminder_refs: rem_refs,
        tracker_refs: trk_refs,
        policy_files,
        markers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn scans_synthetic_asar_header_and_markers() {
        let index_json = serde_json::json!({
            "files": {
                "dist": {
                    "files": {
                        "intentPolicy.js": { "size": 50, "offset": "0" },
                        "main.js": { "size": 100, "offset": "50" }
                    }
                }
            }
        })
        .to_string();
        let body = b"const a = 'systemPrompt'; // system-reminder ip_reminder s-cdn.anthropic.com";
        let path = std::env::temp_dir().join(format!("tb-asar-test-{}.asar", std::process::id()));
        {
            let mut f = File::create(&path).unwrap();
            let jlen = index_json.len() as u32;
            f.write_all(&4u32.to_le_bytes()).unwrap();
            f.write_all(&(jlen + 8).to_le_bytes()).unwrap();
            f.write_all(&(jlen + 4).to_le_bytes()).unwrap();
            f.write_all(&jlen.to_le_bytes()).unwrap();
            f.write_all(index_json.as_bytes()).unwrap();
            f.write_all(body).unwrap();
        }
        let rep = scan_asar_file(&path, Some(Provider::Claude), "Test".into(), None).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(rep.file_count, 2);
        assert_eq!(rep.policy_files, vec!["dist/intentPolicy.js".to_string()]);
        assert_eq!(rep.system_prompt_refs, 1);
        assert_eq!(rep.runtime_reminder_refs, 2);
        assert_eq!(rep.tracker_refs, 1);
    }
}
