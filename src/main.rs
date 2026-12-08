#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-3.0-or-later
//! sigmaos-secmon — authentication-event analyzer.
//!
//! Usage:
//!   sigmaos-secmon scan [FILE|--journal] [--brute N]
//!   sigmaos-secmon attackers [FILE|--journal] [--brute N]
//!   sigmaos-secmon events [FILE|--journal] [--kind KIND] [--limit N]
//!
//! Default source: /var/log/auth.log (or $SIGMAOS_AUTH_LOG).
//! --journal uses `journalctl -u ssh -u sudo -u systemd-logind`.

use security_monitor as lib;
use std::io::Read;
use std::process::Command;

fn usage() -> ! {
    eprintln!("usage: sigmaos-secmon <scan|attackers|events> [FILE|--journal] [opts]");
    std::process::exit(2);
}

fn fetch(args: &[String]) -> Result<String, String> {
    let journal = args.iter().any(|a| a == "--journal");
    // Positional file = first non-flag arg that isn't a subcommand and
    // isn't the value of a preceding flag.
    let value_flags = ["--brute", "--kind", "--limit"];
    let mut file: Option<String> = None;
    let mut i = 2; // skip argv[0] and the subcommand
    while i < args.len() {
        let a = &args[i];
        if value_flags.contains(&a.as_str()) {
            i += 2;
            continue;
        }
        if !a.starts_with('-')
            && !matches!(a.as_str(), "scan" | "attackers" | "events")
            && file.is_none()
        {
            file = Some(a.clone());
        }
        i += 1;
    }
    if journal {
        let prog = std::env::var("SIGMAOS_JOURNALCTL").unwrap_or_else(|_| "journalctl".into());
        let out = Command::new(&prog)
            .args([
                "-u",
                "ssh",
                "-u",
                "sudo",
                "-u",
                "systemd-logind",
                "-u",
                "sshd",
                "--no-pager",
                "-o",
                "short-iso",
            ])
            .output()
            .map_err(|e| format!("{prog}: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "journalctl failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
    }
    let path = file.unwrap_or_else(|| {
        std::env::var("SIGMAOS_AUTH_LOG").unwrap_or_else(|_| "/var/log/auth.log".into())
    });
    let mut buf = String::new();
    std::fs::File::open(&path)
        .and_then(|mut f| f.read_to_string(&mut buf))
        .map_err(|e| format!("read {path}: {e}"))?;
    Ok(buf)
}

fn opt_usize(args: &[String], flag: &str, default: usize) -> usize {
    args.windows(2)
        .find(|w| w[0] == flag)
        .and_then(|w| w[1].parse().ok())
        .unwrap_or(default)
}

fn opt_str<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].as_str())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        usage();
    }
    let cmd = args[1].as_str();
    let brute = opt_usize(&args, "--brute", 5);
    let input = match fetch(&args) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };
    let report = lib::analyze(&input, brute);

    match cmd {
        "scan" => {
            println!("events: {}", report.events.len());
            println!("\nby kind:");
            for (k, n) in &report.by_kind {
                println!("  {:<15} {}", k.label(), n);
            }
            println!("\ntop targeted users:");
            for (u, n) in report.targeted_users.iter().take(5) {
                println!("  {u:<20} {n}");
            }
        }
        "attackers" => {
            if report.attackers.is_empty() {
                println!("no sources with >={} failures", brute);
            }
            for a in &report.attackers {
                println!(
                    "{:<40} {:>4} failures  users: {}",
                    a.source,
                    a.failures,
                    a.users.join(",")
                );
            }
        }
        "events" => {
            let kind_filter = opt_str(&args, "--kind");
            let limit = opt_usize(&args, "--limit", 20);
            let mut shown = 0;
            for e in report.events.iter().rev() {
                if let Some(k) = kind_filter {
                    if e.kind.label() != k {
                        continue;
                    }
                }
                println!(
                    "{} {} {}{}{}",
                    e.timestamp,
                    e.service,
                    e.message,
                    e.user
                        .as_ref()
                        .map(|u| format!(" [user={u}]"))
                        .unwrap_or_default(),
                    e.source
                        .as_ref()
                        .map(|s| format!(" [src={s}]"))
                        .unwrap_or_default(),
                );
                shown += 1;
                if shown >= limit {
                    break;
                }
            }
        }
        _ => usage(),
    }
}
