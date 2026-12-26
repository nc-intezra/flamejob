//! Check that a hashcat install can run every attack flamejob offers: the right
//! release, its attack plugins and data files, and a compute device.
//!
//! The attacks are exercised with `--keyspace`, not looked up by file name. That
//! proves the files are present, complete and readable by this user, wherever
//! hashcat was installed.
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use flamejob_core::{check_hashcat_version, min_hashcat_str};
use tokio::process::Command;

const STEP_TIMEOUT: Duration = Duration::from_secs(120);

async fn run(bin: &str, args: &[&str]) -> Result<(Option<i32>, String), String> {
    let child = Command::new(bin)
        .args(args)
        // hashcat locks its session name; another one may be running on this machine.
        .arg(format!("--session=check-{}", uuid::Uuid::new_v4()))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .output();
    let out = tokio::time::timeout(STEP_TIMEOUT, child)
        .await
        .map_err(|_| format!("`{bin} {}` did not finish in time", args.join(" ")))?
        .map_err(|e| format!("could not start hashcat at `{bin}`: {e}"))?;
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok((out.status.code(), text))
}

/// The last few non-empty lines, on one line.
fn tail(s: &str) -> String {
    let lines: Vec<&str> = s.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    lines[lines.len().saturating_sub(3)..].join(" / ")
}

async fn write_new(path: &Path, body: &[u8]) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;
    let mut f = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .await?;
    f.write_all(body).await?;
    f.flush().await
}

/// Verify the hashcat at `bin`. `scratch` is a writable directory. Returns the
/// version hashcat reports, or what is wrong with the install.
pub async fn verify_hashcat(bin: &str, scratch: &Path) -> Result<String, String> {
    let (_, out) = run(bin, &["--version"]).await?;
    let version = out.lines().next().unwrap_or("").trim().to_string();
    check_hashcat_version(&version)?;

    // A fresh name, and never an existing file: checks can overlap, and one run as
    // root may use a shared folder.
    let words = scratch.join(format!(".hashcat-check-{}.txt", uuid::Uuid::new_v4()));
    write_new(&words, b"flame\njob\n")
        .await
        .map_err(|e| format!("write {}: {e}", words.display()))?;
    let w = words.display().to_string();
    let probes: [(&str, Vec<&str>); 4] = [
        ("-a 4 (PCFG)", vec!["-a", "4", "mask=?d?d?d?d"]),
        ("-a 10 (PRINCE)", vec!["-a", "10", &w]),
        ("-a 12 (hybrid)", vec!["-a", "12", "?d?w", &w]),
        ("-a 13 (token mask)", vec!["-a", "13", "?1?d", "-1", &w]),
    ];
    let mut result = Ok(version);
    for (name, args) in &probes {
        let mut a = vec!["--keyspace", "-m", "0"];
        a.extend(args);
        let (_, out) = run(bin, &a).await?;
        if !out
            .lines()
            .any(|l| l.trim().parse::<u128>().is_ok_and(|k| k > 0))
        {
            result = Err(format!(
                "this hashcat can't run {name}, so its install is incomplete. Reinstall hashcat {} with install-hashcat.sh. hashcat said: {}",
                min_hashcat_str(),
                tail(&out)
            ));
            break;
        }
    }
    let _ = tokio::fs::remove_file(&words).await;
    let version = result?;

    let (code, out) = run(bin, &["-I"]).await?;
    if code != Some(0) || !out.contains("Backend Device ID") {
        return Err(format!(
            "hashcat found no GPU or CPU it can use. Install the runtime: the NVIDIA driver (500 or newer) with CUDA Toolkit 12 or newer, or PoCL 5 or newer for a CPU. hashcat said: {}",
            tail(&out)
        ));
    }
    Ok(version)
}
