//! fj — the flamejob command-line client. Thin wrapper over flamejob-client.
use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use flamejob_api::{HashlistCreate, JobConfig, JobCreate, LoginRequest};
use flamejob_client::Client;
use uuid::Uuid;

#[derive(Parser)]
#[command(name = "fj", about = "flamejob CLI", version)]
struct Cli {
    #[arg(
        long,
        env = "FJ_SERVER",
        default_value = "http://localhost:8443",
        global = true
    )]
    server: String,
    #[arg(long, global = true, help = "emit raw JSON")]
    json: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Authenticate and cache a token
    Login {
        #[arg(long)]
        user: String,
        #[arg(long)]
        password: String,
    },
    /// Show the current identity and roles
    Whoami,
    /// Forget the cached token
    Logout,
    /// Job queue operations
    Job {
        #[command(subcommand)]
        cmd: JobCmd,
    },
    /// Hashlist operations
    Hashlist {
        #[command(subcommand)]
        cmd: HashlistCmd,
    },
    /// File operations (wordlists, rules, masks)
    File {
        #[command(subcommand)]
        cmd: FileCmd,
    },
}

#[derive(Subcommand)]
enum JobCmd {
    Ls,
    Show {
        id: Uuid,
    },
    Submit {
        #[arg(long)]
        hashlist: Uuid,
        #[arg(short = 'a', long, default_value_t = 0)]
        attack_mode: i16,
        #[arg(long)]
        name: String,
        /// A wordlist file id (UUID) already uploaded, or a path to a local
        /// wordlist file, which is uploaded for you.
        ///
        /// For a token mask (`-a 13`) this is the token file for `?1`: one token
        /// per line.
        #[arg(long)]
        wordlist: Option<String>,
        /// Second wordlist (`-a 1`; `?q` of `-a 12`; the `?2` token file of
        /// `-a 13`): a file id or a local path, like --wordlist.
        #[arg(long)]
        wordlist2: Option<String>,
        /// Mask, e.g. '?a?a?a?a?a?a' (`-a 3`), '?d?w?d?d' (`-a 12`, `?w` is the
        /// word) or '?1?1?d' (`-a 13`). Optional for `-a 4`.
        #[arg(long)]
        mask: Option<String>,
        /// A rule file to apply (dictionary attacks): a file id (UUID) already
        /// uploaded, or a path to a local rule file, which is uploaded for you.
        /// Repeat to apply several rule files in order.
        #[arg(long = "rule")]
        rules: Vec<String>,
        /// Attack setting for PCFG (`-a 4`: a ruleset name, or omen=0) or PRINCE
        /// (`-a 10`: pw-min=8). Repeat for several.
        #[arg(long = "setting")]
        settings: Vec<String>,
        #[arg(long, default_value_t = 100)]
        priority: i32,
    },
    Pause {
        id: Uuid,
    },
    Resume {
        id: Uuid,
    },
    Cancel {
        id: Uuid,
    },
    Prio {
        id: Uuid,
        priority: i32,
    },
    /// Rename a job (queued, running or finished)
    Rename {
        id: Uuid,
        name: String,
    },
    /// Follow job and task events over SSE
    Watch {
        id: Uuid,
    },
}

#[derive(Subcommand)]
enum HashlistCmd {
    Ls,
    Create {
        #[arg(long)]
        name: String,
        #[arg(short = 'm', long)]
        hash_type: i32,
    },
    /// Show decrypted cracked results (needs ViewPlaintext)
    Cracked {
        id: Uuid,
    },
    /// Import hashes from a file (one per line)
    Import {
        id: Uuid,
        file: PathBuf,
    },
}

#[derive(Subcommand)]
enum FileCmd {
    Add {
        path: PathBuf,
        #[arg(long, default_value = "other")]
        kind: String,
    },
    Ls,
    Rm {
        id: Uuid,
    },
}

fn token_path() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".config/flamejob/token")
}

fn load_token() -> Option<String> {
    fs::read_to_string(token_path())
        .ok()
        .map(|s| s.trim().to_string())
}

fn save_token(token: &str) -> Result<()> {
    let path = token_path();
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    fs::write(path, token)?;
    Ok(())
}

fn print_json<T: serde::Serialize>(value: &T) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

/// Resolve a file argument that is either an already-uploaded file id (UUID) or
/// a path to a local file, which is uploaded with the given kind and its new id
/// returned.
async fn resolve_file_arg(client: &Client, value: &str, kind: &str) -> Result<Uuid> {
    match Uuid::parse_str(value) {
        Ok(id) => Ok(id),
        Err(_) => {
            let p = std::path::Path::new(value);
            if p.is_file() {
                let f = client.upload_file(p, kind).await?;
                println!("uploaded {kind} {} ({})", f.id, f.name);
                Ok(f.id)
            } else {
                anyhow::bail!(
                    "--{kind} '{value}' is neither a known file id (UUID) nor a path to a local file"
                )
            }
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let client = Client::new(&cli.server).with_token(load_token());

    match cli.cmd {
        Cmd::Login { user, password } => {
            let resp = client
                .login(&LoginRequest {
                    username: user,
                    password,
                })
                .await?;
            save_token(&resp.token).context("saving token")?;
            println!("logged in; roles: {:?}", resp.roles);
        }
        Cmd::Whoami => {
            let me = client.me().await?;
            if cli.json {
                print_json(&me)?;
            } else {
                println!("{} {:?}", me.username, me.roles);
            }
        }
        Cmd::Logout => {
            let _ = fs::remove_file(token_path());
            println!("logged out");
        }
        Cmd::Job { cmd } => match cmd {
            JobCmd::Ls => {
                let jobs = client.list_jobs().await?;
                if cli.json {
                    print_json(&jobs)?;
                } else {
                    for j in &jobs {
                        let ty = j
                            .hash_type
                            .map(flamejob_core::hash_type_label)
                            .unwrap_or_else(|| "-".into());
                        println!(
                            "{}  {:<24}  {:?}  p{}  {ty}",
                            j.id, j.name, j.state, j.priority
                        );
                    }
                }
            }
            JobCmd::Show { id } => print_json(&client.get_job(id).await?)?,
            JobCmd::Submit {
                hashlist,
                attack_mode,
                name,
                wordlist,
                wordlist2,
                mask,
                rules,
                settings,
                priority,
            } => {
                // Each file arg is an existing file id (UUID) or a local path,
                // which is uploaded in the latter case.
                let wordlist_file_id = match wordlist {
                    None => None,
                    Some(w) => Some(resolve_file_arg(&client, &w, "wordlist").await?),
                };
                let wordlist_file_id2 = match wordlist2 {
                    None => None,
                    Some(w) => Some(resolve_file_arg(&client, &w, "wordlist").await?),
                };
                let mut rule_file_ids = Vec::new();
                for r in &rules {
                    rule_file_ids.push(resolve_file_arg(&client, r, "rule").await?);
                }
                let req = JobCreate {
                    name,
                    hashlist_id: hashlist,
                    attack_mode,
                    priority: Some(priority),
                    config: JobConfig {
                        wordlist_file_id,
                        wordlist_file_id2,
                        rule_file_ids,
                        mask,
                        feed_args: settings,
                        extra_args: vec![],
                        custom_raw: None,
                        arg_mode: Default::default(),
                        fanout: Default::default(),
                        burst: None,
                    },
                };
                let job = client.create_job(&req).await?;
                if cli.json {
                    print_json(&job)?;
                } else {
                    println!("submitted {}", job.id);
                }
            }
            JobCmd::Pause { id } => client.job_action(id, "pause").await?,
            JobCmd::Resume { id } => client.job_action(id, "resume").await?,
            JobCmd::Cancel { id } => client.job_action(id, "cancel").await?,
            JobCmd::Prio { id, priority } => client.set_priority(id, priority).await?,
            JobCmd::Rename { id, name } => client.rename_job(id, &name).await?,
            JobCmd::Watch { id } => {
                let target = id.to_string();
                println!("watching {target} (Ctrl-C to stop)");
                client
                    .watch_events(|v| {
                        if let Some(j) = v.get("job_id").and_then(|x| x.as_str()) {
                            if j != target {
                                return;
                            }
                        }
                        println!("{v}");
                    })
                    .await?;
            }
        },
        Cmd::Hashlist { cmd } => match cmd {
            HashlistCmd::Ls => {
                let lists = client.list_hashlists().await?;
                if cli.json {
                    print_json(&lists)?;
                } else {
                    for h in &lists {
                        println!(
                            "{}  {:<24}  -m {}  {}/{}",
                            h.id, h.name, h.hash_type, h.cracked, h.total
                        );
                    }
                }
            }
            HashlistCmd::Create { name, hash_type } => {
                let hl = client
                    .create_hashlist(&HashlistCreate {
                        name,
                        hash_type,
                        sensitive: false,
                    })
                    .await?;
                if cli.json {
                    print_json(&hl)?;
                } else {
                    println!("created {}", hl.id);
                }
            }
            HashlistCmd::Import { id, file } => {
                let text = std::fs::read_to_string(&file)?;
                let hl = client.import_hashes(id, text).await?;
                if cli.json {
                    print_json(&hl)?;
                } else {
                    println!("{} now has {} hashes", hl.id, hl.total);
                }
            }
            HashlistCmd::Cracked { id } => {
                let cracked = client.list_cracked(id).await?;
                if cli.json {
                    print_json(&cracked)?;
                } else {
                    for c in &cracked {
                        println!("{}  ->  {}", c.hash, c.plain);
                    }
                }
            }
        },
        Cmd::File { cmd } => match cmd {
            FileCmd::Add { path, kind } => {
                let f = client.upload_file(&path, &kind).await?;
                if cli.json {
                    print_json(&f)?;
                } else {
                    println!("uploaded {} ({})", f.id, f.name);
                }
            }
            FileCmd::Ls => {
                let files = client.list_files().await?;
                if cli.json {
                    print_json(&files)?;
                } else {
                    for f in &files {
                        println!(
                            "{}  {:<24}  {}  {} bytes",
                            f.id, f.name, f.kind, f.size_bytes
                        );
                    }
                }
            }
            FileCmd::Rm { id } => {
                client.delete_file(id).await?;
                println!("deleted {id}");
            }
        },
    }
    Ok(())
}
