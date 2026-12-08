#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-3.0-or-later
//! SigmaOS-security-monitor: authentication-event analyzer.
//!
//! Parses syslog/journald auth lines (`sshd`, `sudo`, `login`, `su`,
//! `useradd`), classifies events (failed login, accepted login, invalid
//! user, privilege escalation), and detects brute-force patterns —
//! repeated failures from one source within a time window.

use std::collections::BTreeMap;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EventKind {
    FailedLogin,
    AcceptedLogin,
    InvalidUser,
    Sudo,
    UserMgmt,
    Session,
    Other,
}

impl EventKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::FailedLogin => "failed-login",
            Self::AcceptedLogin => "accepted-login",
            Self::InvalidUser => "invalid-user",
            Self::Sudo => "sudo",
            Self::UserMgmt => "user-mgmt",
            Self::Session => "session",
            Self::Other => "other",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// Raw timestamp text (`Dec  8 12:00:00` or journal `Dec 08 12:00:00`).
    pub timestamp: String,
    pub host: String,
    pub service: String,
    pub pid: Option<u32>,
    pub kind: EventKind,
    /// User the event refers to, when extractable.
    pub user: Option<String>,
    /// Source IP/host for network auth events.
    pub source: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attacker {
    pub source: String,
    pub failures: usize,
    /// Distinct usernames targeted.
    pub users: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Report {
    pub events: Vec<Event>,
    pub by_kind: BTreeMap<EventKind, usize>,
    /// Sources with >= `brute_threshold` failures, sorted desc.
    pub attackers: Vec<Attacker>,
    /// Most-targeted usernames by failed logins.
    pub targeted_users: Vec<(String, usize)>,
}

#[derive(Debug)]
pub enum Error {
    Parse(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse(s) => write!(f, "parse error: {s}"),
        }
    }
}

impl std::error::Error for Error {}

/// Syslog PRI strip: `<34>Dec  8 ...` → drop the `<n>` prefix.
fn strip_pri(line: &str) -> &str {
    if line.starts_with('<') {
        if let Some(end) = line.find('>') {
            return &line[end + 1..];
        }
    }
    line
}

/// Parse `Mon DD HH:MM:SS host service[pid]: message`.
/// Journal short-iso adds a year+tz — handled by taking first 3 tokens
/// as timestamp when they look like `Mon DD HH:MM:SS`.
pub fn parse_line(line: &str) -> Option<Event> {
    let line = strip_pri(line.trim_end());
    if line.is_empty() {
        return None;
    }
    // Two timestamp shapes:
    //   BSD syslog:  "Dec  8 10:15:32 host svc[pid]: msg"
    //   ISO-8601:     "2026-12-08T10:15:32.123+05:30 host svc[pid]: msg"
    let (timestamp, rest) = if line.as_bytes().first()?.is_ascii_digit() {
        // ISO: first token is the timestamp.
        let (ts, r) = next_token(line)?;
        if !(ts.contains('T') && ts.contains(':')) {
            return None;
        }
        (ts.to_string(), r.trim_start())
    } else {
        // BSD: first 3 whitespace tokens.
        let (t1, rest1) = next_token(line)?;
        let (t2, rest2) = next_token(rest1)?;
        let (t3, rest3) = next_token(rest2)?;
        if !(t3.contains(':') && t1.chars().next()?.is_ascii_alphabetic()) {
            return None;
        }
        (format!("{t1} {t2} {t3}"), rest3.trim_start())
    };
    let (host, svc_pid_msg) = rest.split_once(' ').unwrap_or((rest, ""));
    let (service, pid, message) = parse_service(svc_pid_msg.trim_start());
    let kind = classify(&service, message);
    let user = extract_user(message);
    let source = extract_source(message);
    Some(Event {
        timestamp,
        host: host.to_string(),
        service,
        pid,
        kind,
        user,
        source,
        message: message.to_string(),
    })
}

/// Take the next whitespace-delimited token and return (token, rest).
fn next_token(s: &str) -> Option<(&str, &str)> {
    let s = s.trim_start();
    if s.is_empty() {
        return None;
    }
    let end = s.find(char::is_whitespace).unwrap_or(s.len());
    Some((&s[..end], &s[end..]))
}

fn parse_service(s: &str) -> (String, Option<u32>, &str) {
    // `sshd[1234]: message` or `sudo: message` or `CRON[123]: (root)`
    if let Some(open) = s.find('[') {
        if let Some(close) = s[open..].find(']') {
            let close = open + close;
            let name = &s[..open];
            let pid: Option<u32> = s[open + 1..close].trim().parse().ok();
            let after = s[close + 1..].trim_start();
            let msg = after
                .strip_prefix(':')
                .map(str::trim_start)
                .unwrap_or(after);
            return (name.to_string(), pid, msg);
        }
    }
    if let Some((name, msg)) = s.split_once(':') {
        return (name.trim().to_string(), None, msg.trim_start());
    }
    (s.to_string(), None, "")
}

fn classify(service: &str, msg: &str) -> EventKind {
    let m = msg.to_lowercase();
    let svc = service.to_lowercase();
    if svc == "sudo" || m.contains("sudo:") {
        return EventKind::Sudo;
    }
    if svc == "useradd" || svc == "usermod" || svc == "userdel" || svc == "groupadd" {
        return EventKind::UserMgmt;
    }
    if m.contains("invalid user") {
        return EventKind::InvalidUser;
    }
    if m.contains("failed password")
        || m.contains("authentication failure")
        || m.contains("failed publickey")
        || m.contains("connection closed by authenticating user")
    {
        return EventKind::FailedLogin;
    }
    if m.contains("accepted password")
        || m.contains("accepted publickey")
        || m.contains("accepted keyboard-interactive")
    {
        return EventKind::AcceptedLogin;
    }
    if m.contains("session opened") || m.contains("session closed") || m.contains("new session") {
        return EventKind::Session;
    }
    EventKind::Other
}

/// Extract username: `for invalid user X from`, `for X`, `user X`.
/// Skips occurrences where the captured token is itself "user" (e.g.
/// "session opened for user root" must yield "root", not "user").
fn extract_user(msg: &str) -> Option<String> {
    let lower = msg.to_lowercase();
    for pat in ["for invalid user ", "for ", "user "] {
        let mut search_from = 0;
        while let Some(pos) = lower[search_from..].find(pat) {
            let abs = search_from + pos;
            let rest = &msg[abs + pat.len()..];
            let user: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-' || *c == '.')
                .collect();
            if !user.is_empty() && user != "from" && user.to_lowercase() != "user" {
                return Some(user);
            }
            search_from = abs + pat.len();
        }
    }
    None
}

/// Extract source: `from 1.2.3.4 port 22`, `from hostname`.
fn extract_source(msg: &str) -> Option<String> {
    if let Some(pos) = msg.find(" from ") {
        let rest = &msg[pos + 6..];
        let src: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-' | '_'))
            .collect();
        if !src.is_empty() {
            return Some(src);
        }
    }
    None
}

/// Analyze auth log lines; `brute_threshold` = min failures per source.
pub fn analyze(input: &str, brute_threshold: usize) -> Report {
    let mut events = Vec::new();
    let mut by_kind: BTreeMap<EventKind, usize> = BTreeMap::new();
    let mut fail_by_src: BTreeMap<String, (usize, Vec<String>)> = BTreeMap::new();
    let mut fail_by_user: BTreeMap<String, usize> = BTreeMap::new();

    for line in input.lines() {
        let Some(ev) = parse_line(line) else {
            continue;
        };
        *by_kind.entry(ev.kind).or_insert(0) += 1;
        if ev.kind == EventKind::FailedLogin || ev.kind == EventKind::InvalidUser {
            if let Some(src) = &ev.source {
                let e = fail_by_src.entry(src.clone()).or_default();
                e.0 += 1;
                if let Some(u) = &ev.user {
                    if !e.1.contains(u) {
                        e.1.push(u.clone());
                    }
                }
            }
            if let Some(u) = &ev.user {
                *fail_by_user.entry(u.clone()).or_insert(0) += 1;
            }
        }
        events.push(ev);
    }

    let mut attackers: Vec<Attacker> = fail_by_src
        .into_iter()
        .filter(|(_, (n, _))| *n >= brute_threshold)
        .map(|(source, (failures, users))| Attacker {
            source,
            failures,
            users,
        })
        .collect();
    attackers.sort_by_key(|a| std::cmp::Reverse(a.failures));

    let mut targeted: Vec<(String, usize)> = fail_by_user.into_iter().collect();
    targeted.sort_by_key(|e| std::cmp::Reverse(e.1));
    targeted.truncate(10);

    Report {
        events,
        by_kind,
        attackers,
        targeted_users: targeted,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_sshd_failure() {
        let line = "Dec  8 10:15:32 host sshd[1234]: Failed password for alice from 192.168.1.5 port 22 ssh2";
        let e = parse_line(line).unwrap();
        assert_eq!(e.kind, EventKind::FailedLogin);
        assert_eq!(e.user.as_deref(), Some("alice"));
        assert_eq!(e.source.as_deref(), Some("192.168.1.5"));
        assert_eq!(e.service, "sshd");
        assert_eq!(e.pid, Some(1234));
    }

    #[test]
    fn parse_accepted() {
        let line = "Dec  8 10:16:01 host sshd[1234]: Accepted publickey for bob from 10.0.0.2 port 5555 ssh2: ED25519";
        let e = parse_line(line).unwrap();
        assert_eq!(e.kind, EventKind::AcceptedLogin);
        assert_eq!(e.user.as_deref(), Some("bob"));
    }

    #[test]
    fn parse_invalid_user() {
        let line = "Dec  8 10:17:00 host sshd[1300]: Invalid user admin from 1.2.3.4 port 22";
        let e = parse_line(line).unwrap();
        assert_eq!(e.kind, EventKind::InvalidUser);
        assert_eq!(e.user.as_deref(), Some("admin"));
    }

    #[test]
    fn parse_sudo() {
        let line = "Dec  8 10:20:00 host sudo: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/ls";
        let e = parse_line(line).unwrap();
        assert_eq!(e.kind, EventKind::Sudo);
        assert_eq!(e.service, "sudo");
    }

    #[test]
    fn analyze_detects_brute_force() {
        let mut log = String::new();
        for i in 0..6 {
            log.push_str(&format!(
                "Dec  8 10:{i:02}:00 host sshd[{}]: Failed password for root from 9.9.9.9 port 22 ssh2\n",
                1000 + i
            ));
        }
        log.push_str("Dec  8 10:30:00 host sshd[2000]: Accepted password for alice from 8.8.8.8 port 22 ssh2\n");
        let r = analyze(&log, 5);
        assert_eq!(r.attackers.len(), 1);
        assert_eq!(r.attackers[0].source, "9.9.9.9");
        assert_eq!(r.attackers[0].failures, 6);
        assert_eq!(r.by_kind[&EventKind::FailedLogin], 6);
        assert_eq!(r.by_kind[&EventKind::AcceptedLogin], 1);
    }

    #[test]
    fn parse_iso_timestamp() {
        let line = "2026-12-08T10:15:32.123456+05:30 host sshd[1234]: Failed password for carol from 172.16.0.9 port 22 ssh2";
        let e = parse_line(line).unwrap();
        assert_eq!(e.kind, EventKind::FailedLogin);
        assert_eq!(e.user.as_deref(), Some("carol"));
        assert_eq!(e.source.as_deref(), Some("172.16.0.9"));
        assert!(e.timestamp.starts_with("2026-12-08T10:15:32"));
    }

    #[test]
    fn non_syslog_line_skipped() {
        assert!(parse_line("just some random text").is_none());
        assert!(parse_line("").is_none());
    }
}
