#!/usr/bin/env python3
"""
cowrie_report.py

Parses a cowrie.log file into structured, report-ready data:

  - sessions.csv   one row per SSH session: who connected, when, what they
                   typed (interactive commands and/or one-shot exec commands),
                   how long the session lasted, and whether it matched the
                   known anti-honeypot fingerprinting probe signature (the
                   uname/arch/cpu/gpu/last/xxxxxx-file-execution recon script
                   seen from automated scanning tools).
  - summary.json   aggregate stats for the whole log: totals, login
                   success/fail counts, top usernames and username/password
                   combos, how many sessions ran real commands vs just
                   connected and did nothing, and how many matched the
                   fingerprint-probe pattern.

Usage:
    python3 cowrie_report.py /path/to/cowrie.log --csv sessions.csv --json summary.json

Re-run any time (e.g. weekly) to regenerate an up-to-date snapshot for the
report as more traffic accumulates.
"""
import argparse
import csv
import json
import re
from collections import Counter, OrderedDict

LINE_RE = re.compile(r'^(?P<ts>\S+) \[(?P<tag>[^\]]+)\] (?P<rest>.*)$')

LOGIN_RE = re.compile(r'^login attempt \[([^/]*)/(.*)\] (succeeded|failed)$')
REMOTE_VER_RE = re.compile(r'^Remote SSH version: (.+)$')
HASSH_RE = re.compile(r'^SSH client hassh fingerprint: (\S+)$')
CMD_RE = re.compile(r'^CMD: ?(.*)$')
CONN_LOST_RE = re.compile(r'^Connection lost after (\d+) milliseconds$')
INIT_LLM_RE = re.compile(r'^Initialized LLM backend server$')
EXEC_CMD_RE = re.compile(r'^Executing command "(.*)"$')
TRANSPORT_RE = re.compile(r'HoneyPotSSHTransport,(\d+),')

# Substrings unique to the automated anti-honeypot fingerprinting probe seen
# in live traffic: it grabs uname/cpu/gpu/uptime/last, then specifically
# tests shell behavior (nonexistent-command errors, script creation +
# execution) to try to detect whether it has landed on a real shell or a
# honeypot/sandbox.
FINGERPRINT_MARKERS = (
    "===SHELL_BEHAVIOR===",
    "path_err=",
    "cmd_err=",
    "execute_err=",
)


def new_session():
    return OrderedDict([
        ("session_id", None),
        ("connect_time", None),
        ("remote_ssh_version", None),
        ("hassh", None),
        ("username", None),
        ("password", None),
        ("auth_result", None),
        ("interactive_commands", []),
        ("exec_commands", []),
        ("fingerprint_probe", False),
        ("duration_ms", None),
    ])


def looks_like_fingerprint_probe(cmd_text):
    return any(marker in cmd_text for marker in FINGERPRINT_MARKERS)


def unwrap_exec_repr(raw):
    """
    raw looks like a Python bytes repr: b'...' or b"..." (the log records
    the exact command Twisted received, rendered via repr()). Strip the
    b-prefix and whichever quote style was used to get the plain text.
    """
    if raw.startswith("b'") and raw.endswith("'"):
        return raw[2:-1]
    if raw.startswith('b"') and raw.endswith('"'):
        return raw[2:-1]
    return raw


def parse_log(path):
    sessions = OrderedDict()
    transport_to_session = {}
    last_session_seen = None

    with open(path, "r", errors="replace") as f:
        for raw_line in f:
            line = raw_line.rstrip("\n")
            m = LINE_RE.match(line)
            if not m:
                continue
            ts, tag, rest = m.group("ts"), m.group("tag"), m.group("rest")

            if tag.startswith("ssh,"):
                parts = tag.split(",", 2)
                if len(parts) < 2:
                    continue
                sess_id = parts[1]

                if "New connection" in rest:
                    s = sessions.setdefault(sess_id, new_session())
                    s["session_id"] = sess_id
                    s["connect_time"] = ts
                    last_session_seen = sess_id
                    continue

                s = sessions.get(sess_id)
                if s is None:
                    s = sessions.setdefault(sess_id, new_session())
                    s["session_id"] = sess_id
                last_session_seen = sess_id

                mm = REMOTE_VER_RE.match(rest)
                if mm:
                    s["remote_ssh_version"] = mm.group(1)
                    continue
                mm = HASSH_RE.match(rest)
                if mm:
                    s["hassh"] = mm.group(1)
                    continue
                mm = LOGIN_RE.match(rest)
                if mm:
                    s["username"], s["password"], s["auth_result"] = mm.groups()
                    continue
                mm = CMD_RE.match(rest)
                if mm:
                    s["interactive_commands"].append(mm.group(1))
                    continue
                mm = CONN_LOST_RE.match(rest)
                if mm:
                    s["duration_ms"] = int(mm.group(1))
                    continue
                continue

            transport_match = TRANSPORT_RE.search(tag)
            if transport_match:
                transport_id = transport_match.group(1)

                if INIT_LLM_RE.match(rest):
                    if last_session_seen is not None:
                        transport_to_session[transport_id] = last_session_seen
                    continue

                mm = EXEC_CMD_RE.match(rest)
                if mm:
                    cmd_text = unwrap_exec_repr(mm.group(1))
                    sess_id = transport_to_session.get(transport_id)
                    if sess_id and sess_id in sessions:
                        sessions[sess_id]["exec_commands"].append(cmd_text)
                        if looks_like_fingerprint_probe(cmd_text):
                            sessions[sess_id]["fingerprint_probe"] = True
                    continue
                continue

    return sessions


def write_csv(sessions, path):
    fields = [
        "session_id", "connect_time", "username", "password", "auth_result",
        "remote_ssh_version", "hassh", "duration_ms",
        "num_interactive_commands", "num_exec_commands", "fingerprint_probe",
        "interactive_commands", "exec_commands",
    ]
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(fields)
        for s in sessions.values():
            w.writerow([
                s["session_id"], s["connect_time"], s["username"], s["password"], s["auth_result"],
                s["remote_ssh_version"], s["hassh"], s["duration_ms"],
                len(s["interactive_commands"]), len(s["exec_commands"]), s["fingerprint_probe"],
                " ;; ".join(s["interactive_commands"]),
                " ;; ".join(c.replace("\n", "\\n") for c in s["exec_commands"]),
            ])


def build_summary(sessions):
    total = len(sessions)
    succeeded = sum(1 for s in sessions.values() if s["auth_result"] == "succeeded")
    failed = sum(1 for s in sessions.values() if s["auth_result"] == "failed")
    no_auth_attempt = sum(1 for s in sessions.values() if s["auth_result"] is None)
    with_interactive_cmds = sum(1 for s in sessions.values() if s["interactive_commands"])
    with_exec_cmds = sum(1 for s in sessions.values() if s["exec_commands"])
    fingerprint_probes = sum(1 for s in sessions.values() if s["fingerprint_probe"])

    usernames = Counter(s["username"] for s in sessions.values() if s["username"] is not None)
    userpass = Counter(
        f'{s["username"]}/{s["password"]}'
        for s in sessions.values() if s["username"] is not None
    )

    return {
        "total_sessions": total,
        "login_succeeded": succeeded,
        "login_failed": failed,
        "no_login_attempt": no_auth_attempt,
        "sessions_with_interactive_commands": with_interactive_cmds,
        "sessions_with_exec_commands": with_exec_cmds,
        "sessions_matching_antihoneypot_fingerprint_probe": fingerprint_probes,
        "top_20_usernames": usernames.most_common(20),
        "top_20_username_password_combos": userpass.most_common(20),
    }


def main():
    ap = argparse.ArgumentParser(description="Parse cowrie.log into report-ready session data.")
    ap.add_argument("logfile", help="Path to cowrie.log")
    ap.add_argument("--csv", default="sessions.csv", help="Output CSV path")
    ap.add_argument("--json", default="summary.json", help="Output JSON summary path")
    args = ap.parse_args()

    sessions = parse_log(args.logfile)
    write_csv(sessions, args.csv)
    summary = build_summary(sessions)
    with open(args.json, "w") as f:
        json.dump(summary, f, indent=2)

    print(f"Parsed {len(sessions)} sessions.")
    print(f"Wrote {args.csv}")
    print(f"Wrote {args.json}")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
