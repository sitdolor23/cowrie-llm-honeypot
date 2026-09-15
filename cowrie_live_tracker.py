#!/usr/bin/env python3
"""
cowrie_live_tracker.py

Live, real-time view of cowrie honeypot activity. Tail-follows cowrie.log
(handles log rotation on cowrie restart) and prints a running feed of what's
happening as it happens: new connections, login attempts, every command
typed (interactive AND one-shot exec commands, even the giant anti-honeypot
fingerprinting script), and a one-line summary the moment each session ends.

It also appends a full JSON record for every finished session to a JSON
Lines file (default: sessions_live.jsonl) — nothing is lost just because it
scrolled off the terminal, and that file can be re-loaded later (pandas,
jq, whatever) for the report without re-parsing the whole multi-hundred-MB
cowrie.log from scratch.

Usage:
    python3 cowrie_live_tracker.py /path/to/cowrie.log [--jsonl sessions_live.jsonl] [--from-start]

Ctrl+C to stop. Safe to leave running indefinitely in a tmux/screen session.
"""
import argparse
import json
import os
import re
import sys
import time
from collections import OrderedDict
from datetime import datetime, timezone

# Python fully buffers stdout when it's not a TTY (e.g. redirected to a file,
# piped, or run under some terminal multiplexers) — for a tool whose entire
# point is showing output as it happens, that's fatal: lines can sit in the
# buffer for a long time, or be lost entirely if the process is killed.
# Force line buffering unconditionally so every print appears immediately.
sys.stdout.reconfigure(line_buffering=True)

LINE_RE = re.compile(r'^(?P<ts>\S+) \[(?P<tag>[^\]]+)\] (?P<rest>.*)$')

LOGIN_RE = re.compile(r'^login attempt \[([^/]*)/(.*)\] (succeeded|failed)$')
REMOTE_VER_RE = re.compile(r'^Remote SSH version: (.+)$')
HASSH_RE = re.compile(r'^SSH client hassh fingerprint: (\S+)$')
CMD_RE = re.compile(r'^CMD: ?(.*)$')
CONN_LOST_RE = re.compile(r'^Connection lost after (\d+) milliseconds$')
INIT_LLM_RE = re.compile(r'^Initialized LLM backend server$')
EXEC_CMD_RE = re.compile(r'^Executing command "(.*)"$')
TRANSPORT_RE = re.compile(r'HoneyPotSSHTransport,(\d+),')

FINGERPRINT_MARKERS = (
    "===SHELL_BEHAVIOR===",
    "path_err=",
    "cmd_err=",
    "execute_err=",
)

MAX_PRINT_LEN = 160  # truncate long commands in the live feed (full text still saved to jsonl)


def now_str():
    return datetime.now().strftime("%H:%M:%S")


def new_session(sess_id, connect_time):
    return OrderedDict([
        ("session_id", sess_id),
        ("connect_time", connect_time),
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
    if raw.startswith("b'") and raw.endswith("'"):
        return raw[2:-1]
    if raw.startswith('b"') and raw.endswith('"'):
        return raw[2:-1]
    return raw


def truncated(text, n=MAX_PRINT_LEN):
    text = text.replace("\n", "\\n")
    if len(text) <= n:
        return text
    return text[:n] + f"... [{len(text) - n} more chars, full text saved to jsonl]"


def follow(path, from_start):
    """
    Generator yielding new lines as they're appended, following cowrie's
    log-rotation behaviour (file gets replaced/truncated on restart).
    """
    f = open(path, "r", errors="replace")
    if not from_start:
        f.seek(0, os.SEEK_END)
    inode = os.fstat(f.fileno()).st_ino

    while True:
        line = f.readline()
        if line:
            yield line
            continue

        time.sleep(0.5)
        try:
            current_inode = os.stat(path).st_ino
        except FileNotFoundError:
            continue
        if current_inode != inode:
            # Log was rotated/replaced (e.g. cowrie restarted) — reopen fresh.
            f.close()
            f = open(path, "r", errors="replace")
            inode = os.fstat(f.fileno()).st_ino


def main():
    ap = argparse.ArgumentParser(description="Live real-time tracker for cowrie.log")
    ap.add_argument("logfile", help="Path to cowrie.log")
    ap.add_argument("--jsonl", default="sessions_live.jsonl",
                     help="Append-only JSON Lines file recording every finished session")
    ap.add_argument("--from-start", action="store_true",
                     help="Process the whole existing log first instead of only new activity")
    args = ap.parse_args()

    sessions = {}
    transport_to_session = {}
    last_session_seen = None

    jsonl_f = open(args.jsonl, "a")

    print(f"Tracking {args.logfile} live. Writing finished sessions to {args.jsonl}. Ctrl+C to stop.\n")

    for raw_line in follow(args.logfile, args.from_start):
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
                sessions[sess_id] = new_session(sess_id, ts)
                last_session_seen = sess_id
                print(f"[{now_str()}] NEW    {sess_id}  {rest}")
                continue

            s = sessions.get(sess_id)
            if s is None:
                s = sessions.setdefault(sess_id, new_session(sess_id, ts))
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
                tag_str = "OK" if s["auth_result"] == "succeeded" else "FAIL"
                print(f"[{now_str()}] AUTH   {sess_id}  {s['username']}/{s['password']} -> {tag_str}")
                continue
            mm = CMD_RE.match(rest)
            if mm:
                cmd = mm.group(1)
                s["interactive_commands"].append(cmd)
                print(f"[{now_str()}] CMD    {sess_id}  $ {truncated(cmd)}")
                continue
            mm = CONN_LOST_RE.match(rest)
            if mm:
                s["duration_ms"] = int(mm.group(1))
                probe_tag = " [FINGERPRINT PROBE]" if s["fingerprint_probe"] else ""
                print(
                    f"[{now_str()}] END    {sess_id}  duration={s['duration_ms']}ms "
                    f"cmds={len(s['interactive_commands'])} exec={len(s['exec_commands'])}"
                    f"{probe_tag}"
                )
                jsonl_f.write(json.dumps(s) + "\n")
                jsonl_f.flush()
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
                    is_probe = looks_like_fingerprint_probe(cmd_text)
                    if is_probe:
                        sessions[sess_id]["fingerprint_probe"] = True
                    probe_tag = " [FINGERPRINT PROBE]" if is_probe else ""
                    print(f"[{now_str()}] EXEC   {sess_id}  $ {truncated(cmd_text)}{probe_tag}")
                continue
            continue


if __name__ == "__main__":
    main()
