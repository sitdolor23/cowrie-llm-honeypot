#!/usr/bin/env python3

import argparse
import json
import os
import re
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, OrderedDict, deque
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LINE_RE = re.compile(r'^(?P<ts>\S+) \[(?P<tag>[^\]]+)\] (?P<rest>.*)$')

LOGIN_RE = re.compile(r'^login attempt \[([^/]*)/(.*)\] (succeeded|failed)$')
REMOTE_VER_RE = re.compile(r'^Remote SSH version: (.+)$')
HASSH_RE = re.compile(r'^SSH client hassh fingerprint: (\S+)$')
CMD_RE = re.compile(r'^CMD: ?(.*)$')
CONN_LOST_RE = re.compile(r'^Connection lost after (\d+) milliseconds$')
TTY_CLOSE_RE = re.compile(r'^Closing TTY Log: .* after (\d+) milliseconds$')
INIT_LLM_RE = re.compile(r'^Initialized LLM backend server$')
EXEC_CMD_RE = re.compile(r'^Executing command "(.*)"$')
TRANSPORT_RE = re.compile(r'HoneyPotSSHTransport[^,]*,(\d+),')
TRANSPORT_CONN_LOST_RE = re.compile(r'^connection lost$')
CHANNEL_OPEN_RE = re.compile(r'^channel open$')

FINGERPRINT_MARKERS = ("===SHELL_BEHAVIOR===", "path_err=", "cmd_err=", "execute_err=")

STATE_LOCK = threading.Lock()
STATE = {
    "stats": {
        "total_sessions": 0,
        "active_now": 0,
        "login_succeeded": 0,
        "login_failed": 0,
        "sessions_with_commands": 0,
        "fingerprint_probes": 0,
        "unique_ips": 0,
        "raw_tcp_connections": 0,
    },
    "completed_sessions": deque(maxlen=200),
    "events": deque(maxlen=500),
    "top_countries": [],
}

# GeoIP lookups are cached per-IP (both in-memory here and effectively for
# free, since --from-start backlog replay is almost entirely 127.0.0.1 and
# never reaches the network at all -- see is_private_ip()). Only genuinely
# new external IPs ever trigger an HTTP call, and each one only once.
GEOIP_LOCK = threading.Lock()
geoip_cache = {}
country_counts = Counter()

# Most real-world sessions -- especially the credential-stuffing bots that
# make up the bulk of honeypot traffic -- authenticate and disconnect
# without cowrie ever logging an explicit "Connection lost" line under the
# ssh, tag; the only signal is one or more "Closing TTY Log" lines, and bots
# often emit several in a rapid burst (one per failed/aborted channel). A
# session is only finalized once SESSION_GRACE_SECONDS pass with no further
# activity after the last such line, so a genuine interactive session that
# briefly touches a failed channel early on doesn't get cut off mid-session
# -- see sweep_idle_sessions().
SESS_LOCK = threading.Lock()
SESSIONS = {}
# Some bots emit an early, spurious "Closing TTY Log" burst (e.g. a failed
# channel/pty attempt) right after login, well before their real shell
# channel opens and a command actually runs -- and a real command's LLM
# round-trip (Ollama generating the fake output) can itself take a couple
# of seconds. A short grace period risks finalizing (and popping from
# SESSIONS) a session that's still genuinely active, right as a real EXEC
# command is in flight -- once popped, the EXEC line has nothing left to
# attach to and silently vanishes. 8s comfortably covers realistic LLM
# latency; CHANNEL_OPEN_RE handling below also explicitly cancels any
# pending close the moment a new channel opens, as a second safety net.
SESSION_GRACE_SECONDS = 8

# Per-source-IP aggregate activity, independent of and outliving individual
# sessions -- an IP that's connected 40 times shows up as 40 rows in
# completed_sessions, but this answers "what has this attacker, as an
# entity, done across all of them": total sessions, login success/fail,
# every command it's ever run (with counts), fingerprint-probe count, and
# first/last-seen. Keyed by src_ip; entries live for the life of the process.
IP_LOCK = threading.Lock()
ip_profiles = {}

# Global username and password leaderboards, independent of IP or session --
# answers "what are attackers actually trying" across the whole honeypot.
# Tracked as two separate tables (not combined pairs) since bots mix and
# match values across attempts and the two lists are more useful on their
# own than as a giant pair table.
CRED_LOCK = threading.Lock()
username_stats = {}
password_stats = {}

# Set from --abuseipdb-key at startup (see main()). None means the "Report
# to AbuseIPDB" button is present in the UI but every attempt fails with a
# clear "not configured" message rather than silently doing nothing.
ABUSEIPDB_KEY = None


def touch_cred_stat(store, value, succeeded):
    """
    Increments the attempt/succeeded/failed counters for one username or
    password value in the given store (username_stats or password_stats),
    creating the entry on first sight. Caller must hold CRED_LOCK.
    """
    c = store.get(value)
    if c is None:
        c = {"value": value, "attempts": 0, "succeeded": 0, "failed": 0}
        store[value] = c
    c["attempts"] += 1
    if succeeded:
        c["succeeded"] += 1
    else:
        c["failed"] += 1
    return c


def report_ip_to_abuseipdb(ip, api_key):
    """
    Submits an abuse report for ip to AbuseIPDB's community reporting API,
    built from that IP's aggregate profile in ip_profiles (session count,
    login success/fail, sample commands, fingerprint-probe status).

    Categories used: 18 (Brute-Force) and 22 (SSH) always; 20 (Exploited
    Host) added if the IP ever got a real command to run, since that's a
    step beyond a bare credential-stuffing attempt. These are AbuseIPDB's
    standard category IDs as of this writing -- worth double-checking
    against their current category list if this ever starts erroring.

    Returns (True, message) on success or (False, message) on any failure
    (network error, bad key, rate limit) -- never raises. On success, also
    stamps ip_profiles[ip]["abuseipdb_reported_at"] so the UI can show the
    IP as already reported and the button doesn't get spammed.
    """
    with IP_LOCK:
        p = ip_profiles.get(ip)
        if p is None:
            return False, "No activity recorded for this IP."
        categories = [18, 22]
        if p["total_commands"] > 0:
            categories.append(20)
        top_cmds = [c for c, _n in p["commands"].most_common(5)]
        comment = (
            f"Cowrie SSH honeypot: {p['total_sessions']} session(s), "
            f"{p['login_succeeded']} successful / {p['login_failed']} failed login attempt(s), "
            f"{p['total_commands']} command(s) executed"
            + (f". Sample commands: {', '.join(top_cmds)}" if top_cmds else "")
            + (". Matched known anti-honeypot fingerprinting probe pattern." if p["fingerprint_probes"] else "")
        )[:1024]  # AbuseIPDB's comment field has a length limit

    try:
        data = urllib.parse.urlencode({
            "ip": ip,
            "categories": ",".join(str(c) for c in categories),
            "comment": comment,
        }).encode("utf-8")
        req = urllib.request.Request(
            "https://api.abuseipdb.com/api/v2/report",
            data=data,
            headers={"Key": api_key, "Accept": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            result = json.loads(resp.read().decode("utf-8"))
        score = result.get("data", {}).get("abuseConfidenceScore")

        with IP_LOCK:
            p = ip_profiles.get(ip)
            if p is not None:
                p["abuseipdb_reported_at"] = iso_now()

        return True, f"Reported to AbuseIPDB. Confidence score now {score}%."
    except urllib.error.HTTPError as e:
        try:
            body = json.loads(e.read().decode("utf-8"))
            detail = body.get("errors", [{}])[0].get("detail", str(e))
        except Exception:
            detail = str(e)
        return False, f"AbuseIPDB rejected the report: {detail}"
    except Exception as e:
        return False, f"Report failed: {e}"


def touch_ip_profile(ip, ts):
    """
    Returns the aggregate profile dict for src_ip, creating it (and stamping
    first_seen) on first contact. Always refreshes last_seen. Caller must
    hold IP_LOCK.
    """
    p = ip_profiles.get(ip)
    if p is None:
        p = {
            "ip": ip,
            "country": "...",
            "proxy": False,
            "hosting": False,
            "abuseipdb_reported_at": None,
            "total_sessions": 0,
            "login_succeeded": 0,
            "login_failed": 0,
            "total_commands": 0,
            "commands": Counter(),
            "fingerprint_probes": 0,
            "first_seen": ts,
            "last_seen": ts,
        }
        ip_profiles[ip] = p
    else:
        p["last_seen"] = ts
    return p


def is_private_ip(ip):
    """
    True for loopback/private/malformed addresses -- anything not worth
    sending to a geolocation lookup because it can't resolve to a real place.
    """
    if not ip or ip == "?":
        return True
    parts = ip.split(".")
    if len(parts) != 4:
        return True
    try:
        first, second = int(parts[0]), int(parts[1])
    except ValueError:
        return True
    if first == 127 or first == 10:
        return True
    if first == 172 and 16 <= second <= 31:
        return True
    if first == 192 and second == 168:
        return True
    return False


def lookup_geoip(ip):
    """
    Resolves an IP's country plus VPN/proxy and datacenter/hosting-provider
    flags using ip-api.com's free, no-key-required endpoint (fine for a
    low-volume honeypot dashboard; rate limit is 45 req/min and this only
    ever calls out once per unique external IP thanks to the cache). Returns
    safe defaults (country "Local") for private/loopback addresses without
    touching the network, and country "Unknown" if the lookup fails for any
    reason (timeout, no route, service down) -- never raises.
    """
    if is_private_ip(ip):
        return {"country": "Local", "proxy": False, "hosting": False}
    with GEOIP_LOCK:
        cached = geoip_cache.get(ip)
    if cached is not None:
        return cached

    info = {"country": "Unknown", "proxy": False, "hosting": False}
    try:
        url = f"http://ip-api.com/json/{ip}?fields=status,country,proxy,hosting"
        with urllib.request.urlopen(url, timeout=3) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        if data.get("status") == "success":
            if data.get("country"):
                info["country"] = data["country"]
            # "proxy" covers known VPN/proxy/Tor exit IPs; "hosting" flags
            # datacenter/cloud-provider IPs (AWS, DigitalOcean, Oracle
            # Cloud, etc.) -- on a honeypot, most "attackers" are rented
            # cloud boxes running scripts rather than home connections, so
            # this is usually the more common flag of the two.
            info["proxy"] = bool(data.get("proxy", False))
            info["hosting"] = bool(data.get("hosting", False))
    except Exception:
        pass

    with GEOIP_LOCK:
        geoip_cache[ip] = info
    return info


def resolve_country_async(sess_id, src_ip, sessions):
    """
    Runs lookup_geoip() off the tail thread and patches the result back onto
    the live session dict (if still connected) and/or the matching entry in
    STATE["completed_sessions"] (if it already ended by the time the lookup
    returns), plus the src_ip's aggregate profile. Also refreshes the Top
    Countries leaderboard.
    """
    info = lookup_geoip(src_ip)
    country = info["country"]

    if country not in ("Local", "Unknown"):
        with GEOIP_LOCK:
            country_counts[country] += 1
            top = country_counts.most_common(8)
        with STATE_LOCK:
            STATE["top_countries"] = [{"country": c, "count": n} for c, n in top]

    with IP_LOCK:
        p = ip_profiles.get(src_ip)
        if p is not None:
            p["country"] = country
            p["proxy"] = info["proxy"]
            p["hosting"] = info["hosting"]

    with STATE_LOCK:
        s = sessions.get(sess_id)
        if s is not None:
            s["country"] = country
        for cs in STATE["completed_sessions"]:
            if cs.get("session_id") == sess_id:
                cs["country"] = country


def now_str():
    return datetime.now().strftime("%H:%M:%S")


def fmt_ts(ts):
    """
    Cowrie log timestamps look like 2026-08-09T14:32:10.123456Z. Pull out
    just the time-of-day for the feed so events show when they actually
    happened in the log, not the wall-clock moment this process happened to
    read the line (which is what made every event in a --from-start replay
    show the same time — hundreds of thousands of backlog lines get read in
    a couple of seconds, and now_str() only reflects "now"). Falls back to
    the raw string if the format ever changes, so this never crashes.
    """
    try:
        t = ts.split("T", 1)[1]
        return t.split(".", 1)[0].rstrip("Z")
    except (IndexError, AttributeError):
        return ts


def parse_ts(ts):
    """
    Parses a cowrie log timestamp (e.g. 2026-08-10T07:41:28.559844Z) into a
    datetime, used to compute a session's real duration (connect line
    timestamp vs. its last-seen line timestamp). Returns None on any format
    surprise rather than raising -- duration then just falls back to a
    wall-clock estimate.
    """
    try:
        return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%fZ")
    except (ValueError, TypeError):
        return None


def iso_now():
    return datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def get_lan_ip():
    """
    Best-effort local LAN IP for the startup message, so the printed URL is
    the one people on the same network can actually use — no hardcoded IP,
    works whether this runs on the Pi (192.168.1.244) or anywhere else.
    Opens a UDP socket toward a public address purely for routing purposes
    (no packets actually sent) to see which local interface would be used.
    """
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
        finally:
            s.close()
    except OSError:
        return "<this-machine-lan-ip>"


def new_session(sess_id, connect_time, src_ip="?", country="?"):
    return OrderedDict([
        ("session_id", sess_id),
        ("connect_time", connect_time),
        ("src_ip", src_ip),
        ("country", country),
        ("remote_ssh_version", None),
        ("hassh", None),
        ("username", None),
        ("password", None),
        ("auth_result", None),
        ("interactive_commands", []),
        ("exec_commands", []),
        ("fingerprint_probe", False),
        ("duration_ms", None),
        ("_had_commands_counted", False),
        ("_pending_close", False),
        ("_last_activity", time.time()),
        ("_created_wall", time.time()),
    ])


def looks_like_fingerprint_probe(cmd_text):
    return any(marker in cmd_text for marker in FINGERPRINT_MARKERS)


def unwrap_exec_repr(raw):
    if raw.startswith("b'") and raw.endswith("'"):
        return raw[2:-1]
    if raw.startswith('b"') and raw.endswith('"'):
        return raw[2:-1]
    return raw


def push_event(evt_type, session_id, text, ts, src_ip="?"):
    with STATE_LOCK:
        STATE["events"].append({
            "time": fmt_ts(ts),
            "type": evt_type,
            "session_id": session_id,
            "src_ip": src_ip,
            "text": text,
        })


def finalize_session(sess_id, ts=None):
    """
    Moves a session out of the live SESSIONS dict and into
    STATE["completed_sessions"], decrementing active_now and pushing an END
    event. Called either immediately (kept for compatibility, in case some
    cowrie build ever logs an explicit "Connection lost after N
    milliseconds" line under the ssh, tag) or, in practice, from
    sweep_idle_sessions() once a session has gone quiet after a
    "Closing TTY Log" line.
    """
    with SESS_LOCK:
        s = SESSIONS.pop(sess_id, None)
    if s is None:
        return

    if s.get("duration_ms") is None:
        start = parse_ts(s.get("connect_time"))
        end = parse_ts(ts) if ts else None
        if start is not None and end is not None:
            s["duration_ms"] = int((end - start).total_seconds() * 1000)
        else:
            s["duration_ms"] = int((time.time() - s.get("_created_wall", time.time())) * 1000)

    with STATE_LOCK:
        STATE["stats"]["active_now"] = max(0, STATE["stats"]["active_now"] - 1)
        STATE["completed_sessions"].append(dict(s))
    push_event("END", sess_id, f"duration={s['duration_ms']}ms", ts or iso_now(), s.get("src_ip", "?"))


def sweep_idle_sessions():
    """
    Runs in its own daemon thread alongside tail_thread(). Most real-world
    sessions -- especially the credential-stuffing bots that make up the
    bulk of honeypot traffic -- authenticate and disconnect without cowrie
    ever logging an explicit "Connection lost" line under the ssh, tag; the
    only signal is one or more "Closing TTY Log" lines (see TTY_CLOSE_RE in
    tail_thread()). Treating the first one as the end would risk cutting off
    a genuine interactive session that briefly touches a failed channel
    early on, so a session marked _pending_close is only finalized once
    SESSION_GRACE_SECONDS pass with no further activity -- any subsequent
    real event (login, command, another TTY close, etc.) resets the clock.
    """
    while True:
        time.sleep(2)
        now = time.time()
        with SESS_LOCK:
            stale = [
                sess_id for sess_id, s in SESSIONS.items()
                if s.get("_pending_close") and now - s.get("_last_activity", now) >= SESSION_GRACE_SECONDS
            ]
        for sess_id in stale:
            finalize_session(sess_id)


def follow(path, from_start):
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
            f.close()
            f = open(path, "r", errors="replace")
            inode = os.fstat(f.fileno()).st_ino


def tail_thread(logfile, from_start):
    transport_to_session = {}
    last_session_seen = None
    seen_ips = set()
    # Maps each successful login to the transport ID that logs "Initialized
    # LLM backend server" for it. A single shared last_session_seen isn't
    # reliable for this: it gets overwritten by unrelated CMD/TTY-close
    # lines from OTHER concurrent sessions on the same or different IPs
    # arriving between a session's own login and its LLM-init lines (this
    # is common under real bot-swarm traffic, confirmed by EXEC events
    # going missing entirely from the live feed under concurrent load).
    # Instead, queue sess_id on successful login and consume it FIFO on the
    # next LLM-init -- each session's own login-then-init order is
    # preserved even when other sessions' unrelated lines interleave
    # between them.
    pending_llm_sessions = deque()
    # "Executing command" lines are logged with a completely different tag
    # -- "SSHChannel session (N) on SSHService ... on HoneyPotSSHTransport
    # (HAProxyProtocolWrapper)" -- that carries no transport ID or IP at
    # all, so it can never be matched via transport_to_session the way
    # channel open / exitCode / connection lost lines are. But a channel's
    # "channel open" line (which DOES have a real transport ID) always
    # immediately, synchronously precedes that same channel's own
    # "Executing command" line -- no LLM wait happens in between, only
    # after -- so pairing them FIFO here is reliable even under heavy
    # concurrent load. See CHANNEL_OPEN_RE and the standalone EXEC_CMD_RE
    # check below (kept outside the transport-tag branch on purpose, since
    # that's the tag EXEC_CMD_RE lines don't have).
    pending_exec_sessions = deque()

    for raw_line in follow(logfile, from_start):
        line = raw_line.rstrip("\n")
        m = LINE_RE.match(line)
        if not m:
            continue
        ts, tag, rest = m.group("ts"), m.group("tag"), m.group("rest")

        if tag.startswith("ssh,"):
            # Tag format is "ssh,<session_id>,<src_ip>" -- src_ip is only
            # meaningful on these session-tagged lines (New connection,
            # login attempt, CMD, Connection lost); the separate
            # HoneyPotSSHTransport-tagged lines used for exec/LLM logging
            # don't carry a reliable peer address of their own, so EXEC
            # events below look the IP up from the session dict instead.
            parts = tag.split(",", 2)
            if len(parts) < 2:
                continue
            sess_id = parts[1]
            src_ip = parts[2] if len(parts) > 2 else "?"

            if "New connection" in rest:
                with SESS_LOCK:
                    SESSIONS[sess_id] = new_session(sess_id, ts, src_ip, country="...")
                last_session_seen = sess_id
                is_new_ip = src_ip not in seen_ips
                seen_ips.add(src_ip)
                with STATE_LOCK:
                    STATE["stats"]["total_sessions"] += 1
                    STATE["stats"]["active_now"] += 1
                    if is_new_ip:
                        STATE["stats"]["unique_ips"] = len(seen_ips)
                with IP_LOCK:
                    p = touch_ip_profile(src_ip, ts)
                    p["total_sessions"] += 1
                push_event("NEW", sess_id, rest, ts, src_ip)
                # GeoIP lookup hits the network (up to a few seconds), so it
                # runs in its own daemon thread rather than blocking log
                # processing -- the session/completed-session dicts are
                # patched in place once it resolves.
                threading.Thread(
                    target=resolve_country_async,
                    args=(sess_id, src_ip, SESSIONS),
                    daemon=True,
                ).start()
                continue

            s = SESSIONS.get(sess_id)
            if s is None:
                # A stray/out-of-order line for a session we don't (or no
                # longer) know about -- e.g. one of a bot's several
                # "Closing TTY Log" lines arriving after the session was
                # already finalized. Used to fabricate a blank placeholder
                # session here, which produced duplicate near-empty entries
                # in completed_sessions; skipping is correct instead.
                continue
            last_session_seen = sess_id
            s["_last_activity"] = time.time()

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
                s["_pending_close"] = False
                with STATE_LOCK:
                    if s["auth_result"] == "succeeded":
                        STATE["stats"]["login_succeeded"] += 1
                    else:
                        STATE["stats"]["login_failed"] += 1
                with IP_LOCK:
                    p = touch_ip_profile(s.get("src_ip", "?"), ts)
                    if s["auth_result"] == "succeeded":
                        p["login_succeeded"] += 1
                    else:
                        p["login_failed"] += 1
                with CRED_LOCK:
                    ok = s["auth_result"] == "succeeded"
                    touch_cred_stat(username_stats, s["username"], ok)
                    touch_cred_stat(password_stats, s["password"], ok)
                if s["auth_result"] == "succeeded":
                    pending_llm_sessions.append(sess_id)
                push_event("AUTH", sess_id, f"{s['username']}/{s['password']} -> {s['auth_result']}", ts, s.get("src_ip", "?"))
                continue
            mm = CMD_RE.match(rest)
            if mm:
                cmd = mm.group(1)
                s["interactive_commands"].append(cmd)
                s["_pending_close"] = False
                if not s["_had_commands_counted"]:
                    s["_had_commands_counted"] = True
                    with STATE_LOCK:
                        STATE["stats"]["sessions_with_commands"] += 1
                with IP_LOCK:
                    p = touch_ip_profile(s.get("src_ip", "?"), ts)
                    p["commands"][cmd] += 1
                    p["total_commands"] += 1
                push_event("CMD", sess_id, cmd, ts, s.get("src_ip", "?"))
                continue
            mm = TTY_CLOSE_RE.match(rest)
            if mm:
                # Not a definitive end on its own -- see sweep_idle_sessions().
                s["_pending_close"] = True
                continue
            mm = CONN_LOST_RE.match(rest)
            if mm:
                s["duration_ms"] = int(mm.group(1))
                finalize_session(sess_id, ts)
                continue
            continue

        transport_match = TRANSPORT_RE.search(tag)
        if transport_match:
            transport_id = transport_match.group(1)

            if INIT_LLM_RE.match(rest):
                if pending_llm_sessions:
                    transport_to_session[transport_id] = pending_llm_sessions.popleft()
                elif last_session_seen is not None:
                    # Fallback only -- shouldn't normally happen, since
                    # every successful login queues itself above.
                    transport_to_session[transport_id] = last_session_seen
                continue

            if CHANNEL_OPEN_RE.match(rest):
                # A new channel opening means this connection is definitely
                # still alive, regardless of any earlier TTY-close burst --
                # cancel any pending idle-close so the sweeper doesn't race
                # a real command that's about to run on it.
                sess_id = transport_to_session.get(transport_id)
                if sess_id and sess_id in SESSIONS:
                    s = SESSIONS[sess_id]
                    s["_pending_close"] = False
                    s["_last_activity"] = time.time()
                    pending_exec_sessions.append(sess_id)
                continue

            if TRANSPORT_CONN_LOST_RE.match(rest):
                # Every accepted TCP connection logs exactly one of these,
                # whether or not it ever went on to exchange real SSH data
                # (see connectionLost() in cowrie's transport.py). Sessions
                # that DO exchange data are already counted precisely via
                # total_sessions (from their own "ssh, New connection"
                # line); the gap between this running count and
                # total_sessions is bare TCP probes -- connections that
                # opened and closed without ever attempting SSH, which
                # never get an ssh, tag at all and would otherwise be
                # invisible on the dashboard.
                with STATE_LOCK:
                    STATE["stats"]["raw_tcp_connections"] += 1
                continue

            continue

        # "Executing command" lines don't carry any tag this code can
        # correlate by ID (see the pending_exec_sessions comment above), so
        # this check runs unconditionally on `rest` rather than being
        # nested under the "ssh," or transport-tag branches above -- it's
        # the only place these lines ever get handled.
        mm = EXEC_CMD_RE.match(rest)
        if mm:
            cmd_text = unwrap_exec_repr(mm.group(1))
            sess_id = pending_exec_sessions.popleft() if pending_exec_sessions else None
            if sess_id and sess_id in SESSIONS:
                s = SESSIONS[sess_id]
                s["exec_commands"].append(cmd_text)
                s["_last_activity"] = time.time()
                s["_pending_close"] = False
                if not s["_had_commands_counted"]:
                    s["_had_commands_counted"] = True
                    with STATE_LOCK:
                        STATE["stats"]["sessions_with_commands"] += 1
                is_probe = looks_like_fingerprint_probe(cmd_text)
                if is_probe and not s["fingerprint_probe"]:
                    s["fingerprint_probe"] = True
                    with STATE_LOCK:
                        STATE["stats"]["fingerprint_probes"] += 1
                with IP_LOCK:
                    p = touch_ip_profile(s.get("src_ip", "?"), ts)
                    p["commands"][cmd_text] += 1
                    p["total_commands"] += 1
                    if is_probe:
                        p["fingerprint_probes"] += 1
                push_event(
                    "EXEC", sess_id,
                    cmd_text + (" [FINGERPRINT PROBE]" if is_probe else ""),
                    ts, s.get("src_ip", "?"),
                )
            continue


PAGE_HTML = """<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>Cowrie Honeypot — Live Dashboard</title>
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body {
    margin: 0; padding: 20px;
    background: #0d1117; color: #c9d1d9;
    font-family: -apple-system, Segoe UI, Roboto, sans-serif;
  }
  h1 { font-size: 18px; color: #58a6ff; margin: 0 0 4px 0; }
  .sub { color: #8b949e; font-size: 12px; margin-bottom: 18px; }
  .stats {
    display: grid; grid-template-columns: repeat(8, 1fr); gap: 10px;
    margin-bottom: 20px;
  }
  .stat {
    background: #161b22; border: 1px solid #30363d; border-radius: 8px;
    padding: 12px; text-align: center;
  }
  .stat .val { font-size: 24px; font-weight: 700; color: #58a6ff; }
  .stat.probe .val { color: #f85149; }
  .stat.active .val { color: #3fb950; }
  .stat .lbl { font-size: 11px; color: #8b949e; margin-top: 4px; }
  .cols { display: grid; grid-template-columns: 1fr 1fr 220px; gap: 16px; }
  .country-row { display: flex; justify-content: space-between; align-items: center; padding: 5px 0; border-bottom: 1px solid #21262d; font-size: 12px; }
  .country-name { color: #c9d1d9; }
  .country-count { color: #58a6ff; font-weight: 700; font-family: monospace; }
  .country-empty { color: #8b949e; font-size: 12px; }
  .panel {
    background: #161b22; border: 1px solid #30363d; border-radius: 8px;
    padding: 12px; height: 60vh; overflow-y: auto;
  }
  .panel h2 { font-size: 13px; color: #8b949e; margin: 0 0 10px 0; text-transform: uppercase; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th { text-align: left; color: #8b949e; font-weight: 600; padding: 4px 6px; border-bottom: 1px solid #30363d; }
  td { padding: 4px 6px; border-bottom: 1px solid #21262d; font-family: monospace; }
  .badge { padding: 1px 6px; border-radius: 4px; font-size: 10px; font-weight: 700; }
  .badge.ok { background: #1f6feb33; color: #58a6ff; }
  .badge.fail { background: #f8514933; color: #f85149; }
  .badge.probe { background: #f8514933; color: #f85149; }
  .feed-item { font-family: monospace; font-size: 12px; padding: 3px 0; border-bottom: 1px solid #21262d; }
  .feed-time { color: #8b949e; }
  .feed-type { font-weight: 700; display: inline-block; width: 46px; }
  .t-NEW { color: #58a6ff; } .t-AUTH { color: #d29922; } .t-CMD { color: #3fb950; }
  .t-EXEC { color: #a371f7; } .t-END { color: #8b949e; }
  .feed-sess { color: #8b949e; }
  .feed-ip { color: #d29922; margin-right: 6px; }
  .sess-row { cursor: pointer; }
  .sess-row:hover td { background: #1c2128; }
  .modal-overlay {
    position: fixed; inset: 0; background: #010409cc;
    display: flex; align-items: center; justify-content: center; z-index: 100;
  }
  .modal-box {
    background: #161b22; border: 1px solid #30363d; border-radius: 8px;
    width: min(640px, 90vw); max-height: 80vh; overflow-y: auto; padding: 16px;
  }
  .modal-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; }
  .modal-header h2 { margin: 0; font-size: 14px; color: #58a6ff; text-transform: none; }
  .modal-close { background: none; border: none; color: #8b949e; font-size: 18px; cursor: pointer; line-height: 1; }
  .modal-close:hover { color: #c9d1d9; }
  .modal-grid { display: grid; grid-template-columns: 120px 1fr; gap: 6px 10px; font-size: 12px; margin-bottom: 14px; }
  .modal-grid dt { color: #8b949e; }
  .modal-grid dd { margin: 0; font-family: monospace; word-break: break-all; }
  .modal-section h3 { font-size: 11px; color: #8b949e; text-transform: uppercase; margin: 0 0 6px 0; }
  .modal-cmd-list { list-style: none; margin: 0 0 14px 0; padding: 0; font-family: monospace; font-size: 12px; }
  .modal-cmd-list li { padding: 3px 6px; border-bottom: 1px solid #21262d; }
  .modal-cmd-list li .cnt { color: #8b949e; float: right; }
  .modal-empty { color: #8b949e; font-size: 12px; font-style: italic; }
  .ip-panel { margin-top: 16px; height: auto; max-height: 55vh; }
  .cred-cols { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-top: 16px; }
  .cred-cols .panel { margin-top: 0; }
  .report-btn { background: #238636; color: #fff; border: none; border-radius: 6px; padding: 6px 12px; font-size: 12px; cursor: pointer; }
  .report-btn:hover:not(:disabled) { background: #2ea043; }
  .report-btn:disabled { background: #30363d; color: #8b949e; cursor: default; }
</style>
</head>
<body>
  <h1>Cowrie Honeypot — Live Dashboard</h1>
  <div class="sub">Auto-refreshes every 2s. Source: server-side tail of cowrie.log.</div>

  <div class="stats" id="stats"></div>

  <div class="cols">
    <div class="panel">
      <h2>Recently Finished Sessions</h2>
      <table id="sessTable">
        <thead><tr><th>Time</th><th>Session</th><th>Src IP</th><th>Country</th><th>User/Pass</th><th>Auth</th><th>Cmds</th><th>Dur</th><th>Probe</th></tr></thead>
        <tbody></tbody>
      </table>
    </div>
    <div class="panel" id="feedPanel">
      <h2>Live Feed</h2>
      <div id="feed"></div>
    </div>
    <div class="panel">
      <h2>Top Countries</h2>
      <div id="countries"></div>
    </div>
  </div>

  <div class="panel ip-panel">
    <h2>Attacker IP Profiles</h2>
    <table id="ipTable">
      <thead><tr><th>IP</th><th>Country</th><th>Network</th><th>Sessions</th><th>Logins OK/Fail</th><th>Cmds Run</th><th>Unique Cmds</th><th>Probes</th><th>First Seen</th><th>Last Seen</th></tr></thead>
      <tbody></tbody>
    </table>
  </div>

  <div class="cred-cols">
    <div class="panel ip-panel">
      <h2>Top Usernames Tried</h2>
      <table id="userTable">
        <thead><tr><th>Username</th><th>Attempts</th><th>Succeeded</th><th>Failed</th></tr></thead>
        <tbody></tbody>
      </table>
    </div>
    <div class="panel ip-panel">
      <h2>Top Passwords Tried</h2>
      <table id="passTable">
        <thead><tr><th>Password</th><th>Attempts</th><th>Succeeded</th><th>Failed</th></tr></thead>
        <tbody></tbody>
      </table>
    </div>
  </div>

  <div class="modal-overlay" id="modalOverlay" style="display:none;">
    <div class="modal-box" id="modalBox"></div>
  </div>

<script>
function esc(s) { const d = document.createElement('div'); d.textContent = s; return d.innerHTML; }

let sessionsById = {};
let ipProfilesById = {};

function fmtList(items, emptyLabel) {
  if (!items || items.length === 0) return `<div class="modal-empty">${emptyLabel}</div>`;
  return `<ul class="modal-cmd-list">${items.map(c => `<li>${esc(c)}</li>`).join('')}</ul>`;
}

function netBadges(p) {
  const badges = [];
  if (p.proxy) badges.push('<span class="badge probe">VPN/PROXY</span>');
  if (p.hosting) badges.push('<span class="badge ok">HOSTING</span>');
  return badges.join(' ');
}

function closeModal() {
  document.getElementById('modalOverlay').style.display = 'none';
}

function openSessionModal(sid) {
  const sess = sessionsById[sid];
  if (!sess) return;
  const badge = sess.auth_result === 'succeeded' ? '<span class="badge ok">OK</span>' : '<span class="badge fail">FAIL</span>';
  document.getElementById('modalBox').innerHTML = `
    <div class="modal-header">
      <h2>Session ${esc(sess.session_id || '')}</h2>
      <button class="modal-close" onclick="closeModal()" aria-label="Close">&times;</button>
    </div>
    <dl class="modal-grid">
      <dt>Connect Time</dt><dd>${esc(sess.connect_time || '')}</dd>
      <dt>Src IP</dt><dd>${esc(sess.src_ip || '?')}</dd>
      <dt>Country</dt><dd>${esc(sess.country || '?')}</dd>
      <dt>Remote Version</dt><dd>${esc(sess.remote_ssh_version || '?')}</dd>
      <dt>HASSH</dt><dd>${esc(sess.hassh || '?')}</dd>
      <dt>Username/Password</dt><dd>${esc(sess.username || '')}/${esc(sess.password || '')}</dd>
      <dt>Auth Result</dt><dd>${badge}</dd>
      <dt>Duration</dt><dd>${sess.duration_ms != null ? sess.duration_ms + 'ms' : '?'}</dd>
      <dt>Fingerprint Probe</dt><dd>${sess.fingerprint_probe ? '<span class="badge probe">PROBE</span>' : 'no'}</dd>
    </dl>
    <div class="modal-section">
      <h3>Interactive Commands (${(sess.interactive_commands || []).length})</h3>
      ${fmtList(sess.interactive_commands, 'No interactive commands typed.')}
    </div>
    <div class="modal-section">
      <h3>Exec Commands (${(sess.exec_commands || []).length})</h3>
      ${fmtList(sess.exec_commands, 'No exec commands run.')}
    </div>
  `;
  document.getElementById('modalOverlay').style.display = 'flex';
}

function openIpModal(ip) {
  const p = ipProfilesById[ip];
  if (!p) return;
  const cmds = p.top_commands || [];
  const cmdList = cmds.length
    ? `<ul class="modal-cmd-list">${cmds.map(c => `<li>${esc(c.cmd)} <span class="cnt">×${c.count}</span></li>`).join('')}</ul>`
    : `<div class="modal-empty">No commands run yet.</div>`;
  document.getElementById('modalBox').innerHTML = `
    <div class="modal-header">
      <h2>${esc(p.ip)}</h2>
      <button class="modal-close" onclick="closeModal()" aria-label="Close">&times;</button>
    </div>
    <dl class="modal-grid">
      <dt>Country</dt><dd>${esc(p.country || '?')}</dd>
      <dt>Network</dt><dd>${netBadges(p) || 'residential/unflagged'}</dd>
      <dt>Sessions</dt><dd>${p.total_sessions}</dd>
      <dt>Logins OK/Fail</dt><dd>${p.login_succeeded}/${p.login_failed}</dd>
      <dt>Commands Run</dt><dd>${p.total_commands} (${p.unique_commands} unique)</dd>
      <dt>Fingerprint Probes</dt><dd>${p.fingerprint_probes}</dd>
      <dt>First Seen</dt><dd>${esc(p.first_seen || '')}</dd>
      <dt>Last Seen</dt><dd>${esc(p.last_seen || '')}</dd>
    </dl>
    <div class="modal-section">
      <h3>Commands Run${cmds.length ? ` (top ${cmds.length} by frequency)` : ''}</h3>
      ${cmdList}
    </div>
    <div class="modal-section">
      <h3>Report</h3>
      <button class="report-btn" id="reportBtn" onclick="reportIp('${esc(p.ip)}')" ${p.abuseipdb_reported_at ? 'disabled' : ''}>
        ${p.abuseipdb_reported_at ? 'Reported ✓' : 'Report to AbuseIPDB'}
      </button>
      <div id="reportStatus" style="margin-top:6px;font-size:12px;color:#8b949e;">
        ${p.abuseipdb_reported_at ? `Last reported ${esc(p.abuseipdb_reported_at)}` : ''}
      </div>
    </div>
  `;
  document.getElementById('modalOverlay').style.display = 'flex';
}

async function reportIp(ip) {
  const btn = document.getElementById('reportBtn');
  const status = document.getElementById('reportStatus');
  btn.disabled = true;
  status.style.color = '#8b949e';
  status.textContent = 'Reporting...';
  try {
    const res = await fetch('/api/report_ip', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip }),
    });
    const data = await res.json();
    status.textContent = data.message;
    if (data.ok) {
      btn.textContent = 'Reported ✓';
      status.style.color = '#3fb950';
    } else {
      btn.disabled = false;
      status.style.color = '#f85149';
    }
  } catch (e) {
    status.textContent = 'Request failed: ' + e;
    status.style.color = '#f85149';
    btn.disabled = false;
  }
}

document.getElementById('modalOverlay').addEventListener('click', (e) => {
  if (e.target.id === 'modalOverlay') closeModal();
});
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') closeModal();
});
document.querySelector('#sessTable tbody').addEventListener('click', (e) => {
  const row = e.target.closest('tr[data-sid]');
  if (row) openSessionModal(row.dataset.sid);
});
document.querySelector('#ipTable tbody').addEventListener('click', (e) => {
  const row = e.target.closest('tr[data-ip]');
  if (row) openIpModal(row.dataset.ip);
});

async function refresh() {
  const res = await fetch('/api/state');
  const data = await res.json();

  const s = data.stats;
  document.getElementById('stats').innerHTML = `
    <div class="stat"><div class="val">${s.total_sessions}</div><div class="lbl">Total Sessions</div></div>
    <div class="stat active"><div class="val">${s.active_now}</div><div class="lbl">Active Now</div></div>
    <div class="stat"><div class="val">${s.login_succeeded}</div><div class="lbl">Logins OK</div></div>
    <div class="stat"><div class="val">${s.login_failed}</div><div class="lbl">Logins Failed</div></div>
    <div class="stat"><div class="val">${s.sessions_with_commands}</div><div class="lbl">Ran Commands</div></div>
    <div class="stat probe"><div class="val">${s.fingerprint_probes}</div><div class="lbl">Fingerprint Probes</div></div>
    <div class="stat"><div class="val">${s.unique_ips}</div><div class="lbl">Unique IPs</div></div>
    <div class="stat"><div class="val">${s.probe_only_connections}</div><div class="lbl">Bare TCP Probes</div></div>
  `;

  sessionsById = {};
  const tbody = document.querySelector('#sessTable tbody');
  tbody.innerHTML = data.completed_sessions.slice().reverse().map(sess => {
    sessionsById[sess.session_id] = sess;
    const badge = sess.auth_result === 'succeeded' ? '<span class="badge ok">OK</span>' : '<span class="badge fail">FAIL</span>';
    const probe = sess.fingerprint_probe ? '<span class="badge probe">PROBE</span>' : '';
    const cmds = (sess.interactive_commands.length + sess.exec_commands.length);
    return `<tr class="sess-row" data-sid="${esc(sess.session_id || '')}">
      <td>${esc(sess.connect_time || '')}</td>
      <td>${esc((sess.session_id || '').slice(0,8))}</td>
      <td>${esc(sess.src_ip || '?')}</td>
      <td>${esc(sess.country || '?')}</td>
      <td>${esc(sess.username || '')}/${esc(sess.password || '')}</td>
      <td>${badge}</td>
      <td>${cmds}</td>
      <td>${sess.duration_ms != null ? sess.duration_ms + 'ms' : ''}</td>
      <td>${probe}</td>
    </tr>`;
  }).join('');

  ipProfilesById = {};
  const ipTbody = document.querySelector('#ipTable tbody');
  ipTbody.innerHTML = (data.ip_profiles || []).map(p => {
    ipProfilesById[p.ip] = p;
    return `<tr class="sess-row" data-ip="${esc(p.ip)}">
      <td>${esc(p.ip)}</td>
      <td>${esc(p.country || '?')}</td>
      <td>${netBadges(p)}</td>
      <td>${p.total_sessions}</td>
      <td>${p.login_succeeded}/${p.login_failed}</td>
      <td>${p.total_commands}</td>
      <td>${p.unique_commands}</td>
      <td>${p.fingerprint_probes}</td>
      <td>${esc(p.first_seen || '')}</td>
      <td>${esc(p.last_seen || '')}</td>
    </tr>`;
  }).join('');

  function renderCredRows(list) {
    return (list || []).map(c => `
      <tr>
        <td>${esc(c.value)}</td>
        <td>${c.attempts}</td>
        <td>${c.succeeded ? `<span class="badge ok">${c.succeeded}</span>` : '0'}</td>
        <td>${c.failed}</td>
      </tr>
    `).join('');
  }
  document.querySelector('#userTable tbody').innerHTML = renderCredRows(data.top_usernames);
  document.querySelector('#passTable tbody').innerHTML = renderCredRows(data.top_passwords);

  const feedPanel = document.getElementById('feedPanel');
  const wasAtBottom = feedPanel.scrollHeight - feedPanel.scrollTop - feedPanel.clientHeight < 40;
  document.getElementById('feed').innerHTML = data.events.map(e => `
    <div class="feed-item">
      <span class="feed-time">${esc(e.time)}</span>
      <span class="feed-type t-${e.type}">${e.type}</span>
      <span class="feed-sess">${esc((e.session_id||'').slice(0,8))}</span>
      <span class="feed-ip">${esc(e.src_ip || '?')}</span>
      ${esc(e.text)}
    </div>
  `).join('');
  if (wasAtBottom) feedPanel.scrollTop = feedPanel.scrollHeight;

  const countries = data.top_countries || [];
  document.getElementById('countries').innerHTML = countries.length
    ? countries.map(c => `
        <div class="country-row">
          <span class="country-name">${esc(c.country)}</span>
          <span class="country-count">${c.count}</span>
        </div>
      `).join('')
    : '<div class="country-empty">No lookups yet</div>';
}

refresh();
setInterval(refresh, 2000);
</script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass  # keep the terminal quiet; the dashboard is the point

    def do_GET(self):
        if self.path == "/" or self.path == "":
            body = PAGE_HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path == "/api/state":
            with STATE_LOCK:
                stats = dict(STATE["stats"])
                # Derived, not stored directly: every accepted TCP
                # connection increments raw_tcp_connections once, and every
                # one that actually exchanges SSH data also increments
                # total_sessions -- the gap between them is bare
                # connect-then-drop probes with no ssh, session at all.
                stats["probe_only_connections"] = max(
                    0, stats["raw_tcp_connections"] - stats["total_sessions"]
                )
                payload = {
                    "stats": stats,
                    "completed_sessions": [
                        {k: v for k, v in s.items() if not k.startswith("_")}
                        for s in list(STATE["completed_sessions"])[-50:]
                    ],
                    "events": list(STATE["events"])[-200:],
                    "top_countries": list(STATE["top_countries"]),
                }
            with IP_LOCK:
                ip_list = []
                for p in ip_profiles.values():
                    ip_list.append({
                        "ip": p["ip"],
                        "country": p["country"],
                        "proxy": p["proxy"],
                        "hosting": p["hosting"],
                        "abuseipdb_reported_at": p["abuseipdb_reported_at"],
                        "total_sessions": p["total_sessions"],
                        "login_succeeded": p["login_succeeded"],
                        "login_failed": p["login_failed"],
                        "total_commands": p["total_commands"],
                        "unique_commands": len(p["commands"]),
                        "fingerprint_probes": p["fingerprint_probes"],
                        "first_seen": p["first_seen"],
                        "last_seen": p["last_seen"],
                        # Full command list, ranked by frequency -- capped at
                        # 200 so one bot spamming the same probe thousands of
                        # times doesn't bloat the payload; that's already far
                        # more than any single IP has distinct commands for.
                        "top_commands": [
                            {"cmd": c, "count": n}
                            for c, n in p["commands"].most_common(200)
                        ],
                    })
                ip_list.sort(key=lambda x: x["total_sessions"], reverse=True)
                payload["ip_profiles"] = ip_list

            with CRED_LOCK:
                payload["top_usernames"] = sorted(
                    username_stats.values(), key=lambda c: c["attempts"], reverse=True
                )[:50]
                payload["top_passwords"] = sorted(
                    password_stats.values(), key=lambda c: c["attempts"], reverse=True
                )[:50]

            body = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        if self.path == "/api/report_ip":
            length = int(self.headers.get("Content-Length", 0) or 0)
            try:
                req_body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
            except Exception:
                req_body = {}
            ip = req_body.get("ip", "")

            if not ip:
                payload = {"ok": False, "message": "Missing IP."}
            elif not ABUSEIPDB_KEY:
                payload = {
                    "ok": False,
                    "message": "No AbuseIPDB API key configured on the server "
                                "(start the dashboard with --abuseipdb-key).",
                }
            else:
                ok, message = report_ip_to_abuseipdb(ip, ABUSEIPDB_KEY)
                payload = {"ok": ok, "message": message}

            body = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        self.send_response(404)
        self.end_headers()


class QuietThreadingHTTPServer(ThreadingHTTPServer):
    """
    A client that closes its connection mid-response (very common for a
    phone polling every 2s over Tailscale -- app backgrounded, phone sleeps,
    network switches WiFi<->cellular) triggers a ConnectionResetError /
    BrokenPipeError while we're writing the reply. That's normal and
    harmless, but the default handler prints a full traceback to stderr for
    every single occurrence -- exactly the kind of log spam we already
    fixed once on the cowrie side. This suppresses just those two expected
    exceptions and still prints anything genuinely unexpected.
    """
    def handle_error(self, request, client_address):
        exc_type = sys.exc_info()[0]
        if exc_type in (ConnectionResetError, BrokenPipeError):
            return
        super().handle_error(request, client_address)


def main():
    ap = argparse.ArgumentParser(description="Live browser dashboard for cowrie.log")
    ap.add_argument("logfile", help="Path to cowrie.log")
    ap.add_argument("--host", default="0.0.0.0", help="Bind address (default 0.0.0.0 = reachable on LAN)")
    ap.add_argument("--port", type=int, default=8081)
    ap.add_argument("--from-start", action="store_true",
                     help="Process the whole existing log first instead of only new activity")
    ap.add_argument("--abuseipdb-key", default=None,
                     help="AbuseIPDB API key -- enables the 'Report to AbuseIPDB' button in the "
                          "IP profile modal. Without it, the button is shown but reports fail with "
                          "a clear 'not configured' message.")
    args = ap.parse_args()

    global ABUSEIPDB_KEY
    ABUSEIPDB_KEY = args.abuseipdb_key

    t = threading.Thread(target=tail_thread, args=(args.logfile, args.from_start), daemon=True)
    t.start()

    sweeper = threading.Thread(target=sweep_idle_sessions, daemon=True)
    sweeper.start()

    server = QuietThreadingHTTPServer((args.host, args.port), Handler)
    lan_ip = get_lan_ip()
    print(f"Dashboard running. Open http://{lan_ip}:{args.port}/ from any browser on the LAN.")
    print("Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
