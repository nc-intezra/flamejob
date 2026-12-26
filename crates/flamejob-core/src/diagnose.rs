//! Job error diagnosis: turn the text of a job or chunk failure into likely
//! causes and things to try. Pure (no IO) so the server, CLI and TUI can share
//! it, and so every rule is unit-tested.
//!
//! The input is whatever flamejob recorded about the failure: hashcat's exit
//! code and the last lines it printed (captured by the runner), an agent-side
//! reason (file fetch, overheat, start failure), or a scheduler reason (sizing,
//! missing inputs). Rules match on lowercase substrings; several can match one
//! error, and each match is reported once, in rule order.
use serde::{Deserialize, Serialize};

/// One likely cause of a failure, with suggested fixes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnosis {
    /// Stable machine-readable id (e.g. `hash_format`), for UIs and tests.
    pub code: String,
    /// Short headline.
    pub title: String,
    /// What this usually means.
    pub cause: String,
    /// Things to try, most likely first.
    pub fixes: Vec<String>,
}

struct Rule {
    code: &'static str,
    /// Any of these (lowercase) substrings triggers the rule.
    needles: &'static [&'static str],
    title: &'static str,
    cause: &'static str,
    fixes: &'static [&'static str],
}

const RULES: &[Rule] = &[
    Rule {
        code: "hash_format",
        needles: &[
            "token length exception",
            "separator unmatched",
            "signature unmatched",
            "salt-length exception",
            "salt-value exception",
            "hash-encoding exception",
            "hash-value exception",
            "line-length exception",
            "no hashes loaded",
        ],
        title: "The hashes don't match the chosen hash type",
        cause: "hashcat could not parse some or all lines of the hashlist as the selected hash mode (-m). \
                Either the mode is wrong, or the lines carry extra fields (usernames, domains, trailing spaces).",
        fixes: &[
            "Check the hash mode: run `hashcat --identify <file>` or compare a line against `hashcat --example-hashes -m <mode>`.",
            "If lines look like `user:hash`, strip the username or add `--username` to the job's custom arguments.",
            "Remove blank lines, Windows line endings and stray whitespace from the hashlist, then re-import it.",
            "If only some lines were rejected, the job may have run on the rest: check how many hashes the hashlist shows.",
        ],
    },
    Rule {
        code: "no_devices",
        needles: &[
            "no devices found",
            "no devices left",
            "no opencl, metal, hip or cuda installation found",
            "no opencl or cuda installation found",
            "clgetplatformids",
            "cuinit",
            "cuda_error_no_device",
            "cl_platform_not_found",
            "nvml_error",
        ],
        title: "hashcat found no usable GPU on the agent",
        cause: "The agent's hashcat could not open a compute backend: the GPU driver or CUDA/OpenCL runtime is missing, \
                broken, or not visible to the account the agent runs as.",
        fixes: &[
            "On the agent, run `nvidia-smi` and `hashcat -I` as the agent's service user. Both should list the GPUs.",
            "Reinstall or update the NVIDIA driver and the CUDA/OpenCL runtime; reboot after a driver update.",
            "Make sure the service user is in the `video` (and on some systems `render`) group.",
            "If the agent runs in a container or VM, check that the GPUs are passed through.",
        ],
    },
    Rule {
        code: "out_of_memory",
        needles: &[
            "out of memory",
            "out_of_memory",
            "cl_out_of_resources",
            "cl_mem_object_allocation_failure",
            "not enough allocatable device memory",
            "insufficient memory",
            "cannot allocate memory",
        ],
        title: "The GPU or host ran out of memory",
        cause: "The attack needs more GPU memory (or host RAM) than was free. Large rule files, big wordlists with -a 1/6/7, \
                slow hash modes and other programs using the GPU all add to this.",
        fixes: &[
            "Check `nvidia-smi` on the agent for other processes holding GPU memory, and stop them.",
            "Lower the workload: add `-w 2` or `-w 1` to the job's custom arguments.",
            "Split the rule file or wordlist, or use a smaller one, and run again.",
            "Pin the job to an agent with more GPU memory.",
        ],
    },
    Rule {
        code: "thermal",
        needles: &[
            "temperature limit",
            "temperature abort",
            "gpu-watchdog",
            "watchdog alarm",
            "overheat protection",
        ],
        title: "A GPU got too hot and the run was stopped",
        cause: "hashcat's temperature watchdog or flamejob's agent overheat protection stopped the chunk to protect the card.",
        fixes: &[
            "Check airflow and fans on the agent; `nvidia-smi -q -d TEMPERATURE` shows current and limit temperatures.",
            "If the agent uses flamejob fan control, check its `--fan-*` settings and that the fan helper is running.",
            "Lower the workload (`-w 2`) so the cards run cooler.",
            "Only if the cards are rated for it: raise hashcat's limit with `--hwmon-temp-abort=<C>` in custom arguments.",
        ],
    },
    Rule {
        code: "kernel_build",
        needles: &[
            "clbuildprogram",
            "nvrtccompileprogram",
            "nvrtc_error",
            "kernel build",
            "build failed",
            "cuda_error_unsupported_ptx_version",
            "cumoduleloaddata",
        ],
        title: "hashcat could not compile its GPU kernel",
        cause: "The GPU driver, the CUDA toolkit and the hashcat version on the agent don't agree, or the kernel cache is stale.",
        fixes: &[
            "Update the NVIDIA driver, or use the hashcat release that matches the installed CUDA version.",
            "Clear hashcat's kernel cache on the agent (the `kernels/` folder next to hashcat, or `~/.cache/hashcat`) and run again.",
            "Run `hashcat -b -m <mode>` on the agent by hand to see the full compiler output.",
        ],
    },
    Rule {
        code: "self_test",
        needles: &["self-test failed", "selftest failed"],
        title: "hashcat's self-test failed on a GPU",
        cause: "The GPU returned a wrong answer for a known hash, usually because of a driver bug, an unstable overclock or a faulty card.",
        fixes: &[
            "Remove any overclock on the agent's GPUs.",
            "Update or roll back the GPU driver.",
            "If one card always fails, exclude it with `-d` in custom arguments, or take the agent out of the pool.",
        ],
    },
    Rule {
        code: "gpu_tables",
        needles: &["can't hold the attack's tables"],
        title: "The GPU is too small for this attack's tables",
        cause: "PCFG (-a 4) and PRINCE (-a 10) keep their tables on the GPU. When they don't fit, hashcat makes them smaller, \
                which renumbers the work. flamejob stops the chunk instead of searching the wrong part.",
        fixes: &[
            "PCFG: add the setting `omen=0`, or lower `costmax` (default 64).",
            "PRINCE: use a smaller wordlist, or limit it with `wl-max`.",
            "Or run the job in a pool whose GPUs have more memory.",
        ],
    },
    Rule {
        code: "hashcat_version",
        needles: &["is too old: flamejob needs hashcat", "its install is incomplete"],
        title: "The agent's hashcat is too old or incomplete",
        cause: "flamejob needs hashcat 8.1.0 or newer, with its plugins and data files.",
        fixes: &[
            "Install it on the agent with `install-hashcat.sh`.",
            "Check it with `fj-agent check-hashcat`.",
        ],
    },
    Rule {
        code: "skip_limit",
        needles: &[
            "use of --skip/--limit is not supported",
            "use of --keyspace is not supported",
            "--skip/--limit",
            "invalid --skip",
            "invalid --limit",
        ],
        title: "The attack can't be split into chunks",
        cause: "flamejob divides a job with hashcat's --skip/--limit. hashcat refuses those with --increment and with mask files, \
                so every chunk fails.",
        fixes: &[
            "Remove `--increment` (or `-i`) from the job's custom arguments; run one job per mask length instead.",
            "Use a single mask instead of a mask file.",
        ],
    },
    Rule {
        code: "bad_arguments",
        needles: &[
            "invalid argument",
            "unknown option",
            "unrecognized option",
            "invalid option",
            "invalid mask",
            "syntax error in mask",
            "invalid hash-mode",
            "invalid attack-mode",
            "invalid hash type",
            "invalid value for",
        ],
        title: "hashcat rejected the job's arguments",
        cause: "An option, the mask or the hash mode was not accepted by the hashcat version on the agent.",
        fixes: &[
            "Check the job's custom arguments and mask for typos; custom charsets are written `-1 ?l?d` and used as `?1`.",
            "Confirm the agent's hashcat supports the hash mode: `hashcat --example-hashes -m <mode>`.",
            "Agents may run different hashcat versions; an option new in one version fails on older agents.",
        ],
    },
    Rule {
        code: "hashcat_missing",
        needles: &[
            "start: no such file",
            "start: the system cannot find",
            "start: program not found",
            "start: permission denied",
            "os error 2)",
        ],
        title: "The agent could not start hashcat",
        cause: "The hashcat binary the agent is configured to use is missing, not executable, or not on its PATH.",
        fixes: &[
            "Check the agent's hashcat setting (`FJ_AGENT_HASHCAT` / `--hashcat`) points at the real binary.",
            "Run that path by hand as the agent's service user, e.g. `hashcat --version`.",
            "On Linux, make sure the binary is executable (`chmod +x`).",
        ],
    },
    Rule {
        code: "fetch_files",
        needles: &["fetch files:", "keyspace file fetch"],
        title: "The agent could not download the job's wordlist or rules",
        cause: "The agent asks the server for each wordlist and rule file before it runs. That download failed: \
                the file is gone, the server was unreachable, or the agent's disk is full.",
        fixes: &[
            "Check the wordlist and rule files still exist on the Files page; re-upload any that were deleted.",
            "Check the agent can reach the server (its TLS certificate is trusted and the port is open).",
            "Check free disk space in the agent's data directory (its `cache/` folder holds the files).",
        ],
    },
    Rule {
        code: "disk",
        needles: &["no space left on device", "disk full", "write hash file:"],
        title: "Disk problem on the agent or server",
        cause: "A file the run needs (hashes, outfile, restore file, cached wordlist) could not be written.",
        fixes: &[
            "Free disk space in the data directory of the machine that ran the chunk.",
            "Check the service user can write to that directory.",
        ],
    },
    Rule {
        code: "permission",
        needles: &["permission denied", "access is denied"],
        title: "Permission denied",
        cause: "The service account could not read or write a file it needs, or could not open the GPU device.",
        fixes: &[
            "Check ownership of the agent's data directory and of the hashcat folder.",
            "Check the service user is in the `video` group for GPU access.",
        ],
    },
    Rule {
        code: "missing_input",
        needles: &[
            "wordlist file",
            "job has no primary input",
            "needs a second input",
            " needs a wordlist",
            " needs a mask",
        ],
        title: "The job's inputs are missing or incomplete",
        cause: "A wordlist the job refers to was deleted, or the attack mode needs an input the job doesn't have \
                (combinator and hybrid attacks need two).",
        fixes: &[
            "Use \"run again\" and choose a wordlist that exists.",
            "For -a 1 pick two wordlists; for -a 6, -a 7 and -a 12 a wordlist and a mask; for -a 13 a token file and a mask.",
        ],
    },
    Rule {
        code: "sizing",
        needles: &[
            "could not size the job",
            "did not return a keyspace",
            "empty keyspace",
            "keyspace probe",
        ],
        title: "The job's size could not be worked out",
        cause: "Before a job starts, an agent runs `hashcat --keyspace` to measure it. The probe failed or got no answer three times, \
                so the job was stopped rather than marked as searched.",
        fixes: &[
            "Look at the reason after \"could not size the job\": if it quotes hashcat, fix that first (it is usually a bad mask, mode or input).",
            "Make sure at least one agent is online and idle, then run the job again.",
            "If agents are slow to answer, check their load and network link to the server.",
        ],
    },
    Rule {
        code: "aborted",
        needles: &[
            "exit code 2 ",
            "exit code 3 ",
            "exit code 4 ",
            "aborted by runtime",
            "aborted by checkpoint",
        ],
        title: "hashcat stopped before finishing the chunk",
        cause: "hashcat was told to stop: a `--runtime` limit or checkpoint in the custom arguments, or someone stopped it on the agent.",
        fixes: &[
            "Remove `--runtime` from the job's custom arguments; flamejob already splits jobs into chunks.",
            "Check nobody is stopping hashcat on the agent by hand.",
        ],
    },
    Rule {
        code: "killed",
        needles: &["terminated by signal", "terminated by a signal"],
        title: "hashcat was killed",
        cause: "The process was ended from outside, most often by the Linux out-of-memory killer, or the agent was restarted mid-run.",
        fixes: &[
            "Check the agent's kernel log for the out-of-memory killer: `journalctl -k | grep -i oom`.",
            "Check the agent service didn't restart: `journalctl -u flamejob-agent`.",
        ],
    },
];

/// Shown when nothing more specific matched.
fn generic(error: &str) -> Diagnosis {
    let legacy = error
        .trim()
        .eq_ignore_ascii_case("chunk failed after retries");
    if legacy {
        return Diagnosis {
            code: "no_detail".into(),
            title: "The cause was not recorded".into(),
            cause: "This job failed on a server or agent older than v2.7.3, which did not keep hashcat's output. \
                    flamejob only knows that a chunk failed on every retry."
                .into(),
            fixes: vec![
                "Run the job again once the server and agents are on v2.7.3 or later; the cause will then show here.".into(),
                "Meanwhile, look in the agent logs: `journalctl -u flamejob-agent` on Linux, the Event Log on Windows.".into(),
                "The server logs agent-reported errors as \"agent reported error\": `journalctl -u flamejob-server | grep 'agent reported error'`.".into(),
            ],
        };
    }
    Diagnosis {
        code: "unknown".into(),
        title: "No known cause matched".into(),
        cause: "flamejob doesn't recognise this message. The text above is exactly what hashcat or the agent reported.".into(),
        fixes: vec![
            "Search the message on the hashcat forum or wiki.".into(),
            "Re-run the hashcat command on the agent by hand with the same mode, attack and inputs to see the full output.".into(),
            "Check the agent logs (`journalctl -u flamejob-agent`) around the time the chunk failed.".into(),
        ],
    }
}

/// Likely causes for an error message, most specific first. Never empty.
pub fn diagnose(error: &str) -> Vec<Diagnosis> {
    let hay = format!("{} ", error.to_lowercase());
    let mut out: Vec<Diagnosis> = RULES
        .iter()
        .filter(|r| r.needles.iter().any(|n| hay.contains(n)))
        .map(|r| Diagnosis {
            code: r.code.into(),
            title: r.title.into(),
            cause: r.cause.into(),
            fixes: r.fixes.iter().map(|f| (*f).to_string()).collect(),
        })
        .collect();
    // "permission denied" while starting hashcat is the more specific rule.
    if out.iter().any(|d| d.code == "hashcat_missing") {
        out.retain(|d| d.code != "permission");
    }
    if out.is_empty() {
        out.push(generic(error));
    }
    out
}

/// What a hashcat process exit code means. Unix reports hashcat's negative
/// codes as 256 + code (so -1 arrives as 255); both forms are accepted.
pub fn hashcat_exit_meaning(code: i32) -> &'static str {
    let c = if code > 127 { code - 256 } else { code };
    match c {
        0 => "cracked",
        1 => "exhausted",
        2 => "aborted",
        3 => "aborted by checkpoint",
        4 => "aborted by runtime",
        -1 => "error",
        -2 => "GPU watchdog alarm (temperature limit reached)",
        c if c < -2 => "backend or device error",
        _ => "unrecognised exit code",
    }
}

/// Remove hash material from hashcat's parse errors before an error is stored
/// or shown. hashcat quotes the offending line, e.g.
/// `Hashfile 'x' on line 12 (5f4d…): Token length exception`, and a hash is
/// not something every viewer of the job list should see. Line numbers stay.
pub fn redact_error(s: &str) -> String {
    s.lines().map(redact_line).collect::<Vec<_>>().join("\n")
}

fn redact_line(line: &str) -> String {
    // `... on line N (HASH): reason`
    if let Some(at) = line.find(" on line ") {
        let rest = &line[at..];
        if let (Some(open), Some(close)) = (rest.find(" ("), rest.rfind("): ")) {
            if open < close {
                return format!("{}{} (…){}", &line[..at], &rest[..open], &rest[close + 1..]);
            }
        }
    }
    // `Hash 'HASH': reason`
    if let Some(rest) = line.trim_start().strip_prefix("Hash '") {
        if let Some(end) = rest.rfind("': ") {
            let indent = &line[..line.len() - line.trim_start().len()];
            return format!("{indent}Hash '…'{}", &rest[end + 1..]);
        }
    }
    line.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn codes(e: &str) -> Vec<String> {
        diagnose(e).into_iter().map(|d| d.code).collect()
    }

    #[test]
    fn hash_format_errors() {
        assert_eq!(
            codes("hashcat exited with exit code 255 (error):\nNo hashes loaded."),
            ["hash_format"]
        );
        assert_eq!(
            codes("Hashfile 'x' on line 1 (…): Token length exception"),
            ["hash_format"]
        );
    }

    #[test]
    fn device_and_memory_errors() {
        assert_eq!(codes("No devices found/left."), ["no_devices"]);
        assert_eq!(
            codes("ATTENTION! No OpenCL, Metal, HIP or CUDA installation found."),
            ["no_devices"]
        );
        assert_eq!(
            codes("clCreateBuffer(): CL_OUT_OF_RESOURCES"),
            ["out_of_memory"]
        );
        assert_eq!(codes("cuMemAlloc(): out of memory"), ["out_of_memory"]);
    }

    #[test]
    fn thermal_from_watchdog_or_agent() {
        assert_eq!(codes("hashcat exited with exit code 254 (GPU watchdog alarm (temperature limit reached))"), ["thermal"]);
        assert_eq!(
            codes("overheat protection: GPU0 at 93C; task stopped"),
            ["thermal"]
        );
    }

    #[test]
    fn skip_limit_beats_generic_args() {
        // The same limit, met when the job is sized instead of when it runs.
        assert_eq!(
            codes(
                "could not size the job: the agent's keyspace probe failed: \
                 Use of --keyspace is not supported with --increment or mask files."
            )[0],
            "skip_limit"
        );
        let c = codes("Use of --skip/--limit is not supported with --increment or mask files.");
        assert_eq!(c[0], "skip_limit");
    }

    #[test]
    fn start_failure_is_not_also_permission() {
        assert_eq!(
            codes("start: Permission denied (os error 13)"),
            ["hashcat_missing"]
        );
        assert_eq!(
            codes("start: No such file or directory (os error 2)"),
            ["hashcat_missing"]
        );
    }

    #[test]
    fn scheduler_reasons() {
        assert_eq!(
            codes("could not size the job: the agent did not return a keyspace in time"),
            ["sizing"]
        );
        assert_eq!(codes("wordlist file 0000 not found"), ["missing_input"]);
        assert_eq!(codes("fetch files: HTTP 404"), ["fetch_files"]);
    }

    #[test]
    fn aborted_matches_exit_code_with_trailing_space_only() {
        assert_eq!(
            codes("hashcat exited with exit code 4 (aborted by runtime)"),
            ["aborted"]
        );
        // exit code 254 must not read as "exit code 2"
        assert!(!codes("hashcat exited with exit code 254 (x)").contains(&"aborted".to_string()));
    }

    #[test]
    fn legacy_and_unknown_fall_back() {
        assert_eq!(codes("chunk failed after retries"), ["no_detail"]);
        assert_eq!(codes("something new"), ["unknown"]);
        assert!(!diagnose("").is_empty());
    }

    #[test]
    fn exit_meanings() {
        assert_eq!(hashcat_exit_meaning(1), "exhausted");
        assert_eq!(hashcat_exit_meaning(255), "error");
        assert_eq!(hashcat_exit_meaning(-1), "error");
        assert!(hashcat_exit_meaning(254).starts_with("GPU watchdog"));
    }

    #[test]
    fn redacts_quoted_hashes_but_keeps_line_numbers() {
        let r = redact_error(
            "Hashfile '/d/j.hashes' on line 3 (aad3b435b51404ee:abc): Token length exception",
        );
        assert_eq!(
            r,
            "Hashfile '/d/j.hashes' on line 3 (…): Token length exception"
        );
        let r = redact_error("  Hash '5f4dcc3b5aa765d61d8327deb882cf99': Separator unmatched");
        assert_eq!(r, "  Hash '…': Separator unmatched");
        assert_eq!(redact_error("No hashes loaded."), "No hashes loaded.");
    }
}
