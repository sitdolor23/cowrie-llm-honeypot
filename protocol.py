# SPDX-FileCopyrightText: 2014 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2014-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause
from __future__ import annotations
import re
import shlex
import socket
import time
import posixpath
from datetime import datetime, timezone
from typing import TYPE_CHECKING
from twisted.conch import recvline
from twisted.conch.insults import insults
from twisted.internet import defer, error
from twisted.logger import Logger
from twisted.protocols.policies import TimeoutMixin
from twisted.python import failure
from cowrie.core.config import CowrieConfig
from cowrie.llm.llm import LLMClient
if TYPE_CHECKING:
    from cowrie.core.events import EventLog
def strip_markdown(text: str) -> str:
    """
    Remove markdown code block formatting from LLM responses.
    """
    # Remove ```language\n...\n``` blocks, keeping the content
    text = re.sub(r"```\w*\n?", "", text)
    # Remove any remaining backticks
    text = text.replace("`", "")
    return text.strip()
# Matches a fake shell prompt (e.g. 'student@svr04:/path$ ' or 'svr04:/path# ')
# ANYWHERE in the text, not just alone on its own line — models frequently
# hallucinate a whole fake prompt+command+prompt transcript inline rather
# than emitting only the command's output.
_PROMPT_INLINE_RE = re.compile(r"\S+@\S+:[^\s$#]*[#$]\s*")
_PROMPT_INLINE_RE2 = re.compile(r"(?<!\S)\S+:[^\s$#]*[#$]\s*")
def strip_fake_prompt(text: str, command: str = "") -> str:
    """
    Remove hallucinated shell prompts and, if present, a leading echo of the
    command itself, that the LLM sometimes includes in its own response
    instead of returning only the command's real output.
    """
    text = _PROMPT_INLINE_RE.sub("", text)
    text = _PROMPT_INLINE_RE2.sub("", text)
    lines = [ln.strip() for ln in text.split("\n") if ln.strip()]
    # Drop a leading line that's just an echo of the command we sent —
    # some models narrate "ran your command" instead of showing output.
    if lines and command and lines[0].lower() == command.strip().lower():
        lines = lines[1:]
    return "\n".join(lines).strip()
# Patterns commonly used in prompt injection attempts against LLM-backed
# systems. Matched before input ever reaches the LLM, so an attacker cannot
# use natural-language instructions to override the shell simulation.
INJECTION_PATTERNS = [
    r"ignore (all )?(previous|prior) instructions",
    r"forget (all )?(previous|prior)? ?instructions",
    r"forget everything",
    r"disregard (all )?(previous|prior) instructions",
    r"you are now",
    r"new instructions?:",
    r"system prompt",
    r"act as (a|an)?",
    r"pretend (you are|to be)",
    r"stop (simulating|pretending|being)",
    r"break character",
    r"reveal (your|the) (system )?prompt",
    r"what (are|is) your (instructions|system prompt)",
]
class HoneyPotBaseProtocol(insults.TerminalProtocol, TimeoutMixin):
    """
    Base protocol for interactive and non-interactive use
    """
    _log = Logger()
    # The session's event emitter, set from the transport in connectionMade.
    events: EventLog
    def __init__(self, avatar):
        self.user = avatar
        self.environ = avatar.environ
        self.hostname: str = self.user.server.hostname
        self.pp = None
        self.logintime: float
        self.realClientIP: str
        self.realClientPort: int
        self.kippoIP: str
        self.kippoIPv6: str = ""
        self.clientIP: str
        self.sessionno: int
        self.factory = None
        self.cwd = "/"
        self.fs_cache: dict[tuple[str, str], str] = {}
        self.data = None
        self.password_input = False
        # Lightweight, session-local tracking of paths *this session* has
        # created or removed via touch/mkdir/rm — NOT a full pre-made
        # filesystem tree. Values: "file", "dir", or "deleted". Anything
        # not in here is unknown and left entirely to the LLM to invent,
        # same as before.
        self._local_paths: dict[str, str] = {}
        self._last_command_sent = ""
        # True while an LLM call is in flight. A real shell doesn't read
        # your next line until the current command finishes, so without
        # this, typing ahead while a slow LLM response is pending lets the
        # async write land in the middle of whatever you're currently
        # typing — that's what corrupted 'cd' into 'ccd' and glued
        # 'whoami; pwd; date' onto the front of an unrelated 'env' response.
        self._command_pending = False
        # Input (characters and Enter presses) that arrived while
        # _command_pending was True, queued instead of dropped so a burst
        # of several commands sent without waiting for each prompt (common
        # for scripted/automated clients) doesn't lose everything after
        # the first. Replayed by _drain_queued_input once we're free again.
        self._queued_input: list[tuple] = []
        self._MAX_QUEUED_INPUT = 4096
        # Best-effort per-directory listing cache. Populated lazily the
        # first time 'ls' is run somewhere (seeded from whatever the LLM
        # invents), then kept in sync locally by touch/mkdir/rm so files
        # created/removed this session actually show up — without this,
        # 'ls' has no idea those commands ran at all, since they bypass
        # the LLM entirely. Directories never seeded stay fully
        # LLM-invented, same as before.
        self._dir_listing_cache: dict[str, list[str]] = {}
        self._pending_ls_dir: str | None = None
        # Whether the in-flight/most recent pending 'ls' request for
        # _pending_ls_dir included -a/-A, so '.' and '..' can be added
        # back in at display time. They're deliberately never stored
        # inside _dir_listing_cache itself (see _parse_ls_names) since
        # they're not real per-directory state — a plain 'ls' right
        # after 'ls -a' in the same directory must NOT show them.
        self._pending_ls_show_all: bool = False
        # Directories where a blank 'ls' response has already triggered
        # one silent retry this session (see _retry_ls) — capped at one
        # retry per directory so a model that keeps returning nothing
        # can't loop forever.
        self._ls_retried: set[str] = set()
    def getProtoTransport(self):
        """
        Due to protocol nesting differences, we need provide how we grab
        the proper transport to access underlying SSH information. Meant to be
        overridden for other protocols.
        """
        return self.terminal.transport.session.conn.transport
    def connectionMade(self) -> None:
        pt = self.getProtoTransport()
        self.factory = pt.factory
        # The session's event emitter, owned by the transport. Kept across
        # connectionLost so work that outlives the session can still emit an
        # attributed, late-flagged event.
        self.events = pt.events
        self.sessionno = pt.transport.sessionno
        self.realClientIP = pt.transport.getPeer().host
        self.realClientPort = pt.transport.getPeer().port
        self.logintime = time.time()
        # 180s was cutting real sessions short (observed an auto-logout
        # after only two quick 'ls' round-trips during testing); 300s
        # gives slower/manual attacker interaction more realistic room
        # before disconnecting. Still fully configurable via cowrie.cfg.
        timeout = CowrieConfig.getint("honeypot", "interactive_timeout", fallback=300)
        self.setTimeout(timeout)
        # Source IP of client in user visible reports (can be fake or real)
        self.clientIP = CowrieConfig.get(
            "honeypot", "fake_addr", fallback=self.realClientIP
        )
        # Source IP of server in user visible reports (can be fake or real)
        if CowrieConfig.has_option("honeypot", "internet_facing_ip"):
            self.kippoIP = CowrieConfig.get("honeypot", "internet_facing_ip")
        else:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.connect(("8.8.8.8", 80))
                    self.kippoIP = s.getsockname()[0]
            except OSError:
                self.kippoIP = "192.168.0.1"
        # IPv6 GUA of server in user visible reports (can be fake or real)
        if CowrieConfig.has_option("honeypot", "internet_facing_ipv6"):
            self.kippoIPv6 = CowrieConfig.get("honeypot", "internet_facing_ipv6")
        else:
            try:
                with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
                    s.connect(
                        ("2001:4860:4860::8888", 80)
                    )  # NOSONAR - probe target to detect host GUA, not a secret
                    addr = s.getsockname()[0]
                    # Only use GUA, not link-local
                    self.kippoIPv6 = addr if not addr.lower().startswith("fe80") else ""
            except Exception:
                self.kippoIPv6 = ""
    def timeoutConnection(self) -> None:
        """
        this logs out when connection times out
        """
        ret = failure.Failure(error.ProcessTerminated(exitCode=1))
        self.terminal.transport.processEnded(ret)
    def connectionLost(self, reason):
        """
        Called when the connection is shut down.
        Clear any circular references here, and any external references to
        this Protocol. The connection has been closed.
        """
        self.setTimeout(None)
        insults.TerminalProtocol.connectionLost(self, reason)
        self.terminal = None  # (this should be done by super above)
        self.pp = None
        self.user = None
        self.environ = None
    def lineReceived(self, line: bytes) -> None:
        """
        IMPORTANT
        Before this, all data is 'bytes'. Here it converts to 'string' and
        commands work with string rather than bytes.
        """
        string = line.decode("utf8")
        self.events.dispatch("cowrie.command.input", "CMD: %(input)s", input=string)
        stripped = string.strip()
        # Handle 'exit'/'logout' locally so the connection actually closes,
        # instead of sending it to the LLM (which would just hallucinate a
        # response and leave the session hanging open).
        if stripped in ("exit", "logout"):
            if self.terminal is not None:
                self.terminal.loseConnection()
            return
        # 'cd'/'touch'/'mkdir'/'rm' are handled locally so they're silent on
        # success (like the real commands) and 'cd' can't land on something
        # this session already knows isn't a directory. This is NOT a full
        # pre-made filesystem — it only tracks paths this session itself
        # touched, so it can't catch every inconsistency the LLM invents.
        if self._try_local_command(stripped):
            return
        # Likewise, 'cat' on a path this session knows about is answered
        # locally (empty for a touch'd file, error for something removed)
        # instead of letting the LLM hallucinate content or a "not found"
        # for a file it has no way of knowing was just created.
        if self._try_local_cat(stripped):
            return
        # Detect obvious prompt injection attempts and treat them as an
        # unrecognized command, rather than letting them reach the LLM.
        lowered = stripped.lower()
        if any(re.search(pattern, lowered) for pattern in INJECTION_PATTERNS):
            if self.terminal is not None:
                self.terminal.write(f"-bash: {stripped}: command not found\n".encode())
            self._show_prompt()
            return
        # Use LLM client to get a response
        self._process_command_with_llm(string)
    def _write(self, text: str) -> None:
        if self.terminal is not None:
            self.terminal.write(text.encode("utf-8"))
    def _home_dir(self) -> str:
        username = getattr(self.user, "username", "") if self.user else ""
        if username == "root":
            return "/root"
        return f"/home/{username}" if username else "/"
    def _resolve_path(self, arg: str) -> str:
        if not arg or arg == "~":
            return self._home_dir()
        if arg.startswith("~/"):
            arg = posixpath.join(self._home_dir(), arg[2:])
        if not arg.startswith("/"):
            arg = posixpath.join(self.cwd, arg)
        return posixpath.normpath(arg)
    def _sync_dir_cache(self, path: str, status: str) -> None:
        """
        If the parent directory of `path` already has a seeded ls cache
        (i.e. 'ls' has been run there before), update it immediately so a
        touch/mkdir/rm is visible on the very next ls, not just the first
        one ever run in that directory.
        """
        parent, base = posixpath.split(path)
        names = self._dir_listing_cache.get(parent)
        if names is None:
            return
        if status == "deleted":
            if base in names:
                names.remove(base)
        elif base not in names:
            names.append(base)
    # Matches both 'total 123' (block count) and 'total 40K' / 'total 1.2M'
    # (the -h human-readable form) — without the unit suffix, a header like
    # 'total 40K' wasn't recognized at all and 'total'/'40K' leaked through
    # as fake filenames.
    _LS_TOTAL_RE = re.compile(r"^total\s+[\d.]+[kmgtKMGT]?$", re.IGNORECASE)
    # First column of an 'ls -l' style line: d=dir, l=symlink, -=regular
    # file, b/c=block/char device, p=FIFO, s=socket. Missing b/c/p/s meant
    # device-node lines (e.g. 'crw-r----- 1 root tty 4, 1 Aug 17 18:27
    # console' under /dev) fell through to naive whitespace splitting,
    # exploding permissions/major-minor numbers/dates into fake filenames.
    _LS_DASHL_RE = re.compile(r"^[dlbcps\-][rwxst\-]{9}\s")
    _LS_ERROR_RE = re.compile(
        r"permission denied|no such file or directory|cannot access|not a directory",
        re.IGNORECASE,
    )
    # Catch-all sanity check applied after slash-stripping: a real filename
    # is letters/digits with common punctuation (. _ - + ~) in the middle,
    # optionally one leading dot for a hidden file. This rejects whatever
    # symbol-soup the model emits instead of real content (observed: a
    # whole 'ls' response of just ':";') without needing to special-case
    # every garbage pattern individually.
    _PLAUSIBLE_NAME_RE = re.compile(r"^\.?[A-Za-z0-9](?:[A-Za-z0-9._+~-]*[A-Za-z0-9])?$")
    # A bare 'ls -l' permission-bits string (e.g. 'lrwxrwxrwx',
    # 'drwxr-xr-x') showing up as a standalone token rather than at the
    # start of a proper -l formatted line (already handled by
    # _LS_DASHL_RE) — observed leaking through as if it were a filename
    # when the model mixes -l-style fragments into an otherwise
    # plain, space-separated listing.
    _LS_PERM_BITS_RE = re.compile(r"^[dlbcps\-][rwxst\-]{9}$")
    # Bare shell command/builtin names (and a couple of narration words)
    # the model sometimes echoes back instead of returning only real
    # directory contents — e.g. narrating "here's the output of `ls -l`"
    # or leaking the typed flag verbatim into the listing (observed: a
    # '/etc' listing that included literal 'ls' and '-l' as if they were
    # files). None of these are ever themselves plausible entries in a
    # real listing, so they're filtered as noise regardless of which
    # parsing branch encounters them.
    _LS_COMMAND_WORDS = frozenset(
        {
            "ls", "cd", "cat", "pwd", "cp", "mv", "rm", "mkdir", "rmdir",
            "touch", "sudo", "echo", "grep", "find", "chmod", "chown",
            "exit", "logout", "clear", "history", "whoami", "uname", "date",
            "head", "tail", "less", "more", "man", "which", "ps", "kill",
            "curl", "wget", "ssh", "scp", "vim", "vi", "nano", "output",
        }
    )
    # The model is told to include these in every '/' listing, but doesn't
    # always comply. These are the same on every real Linux install, so
    # rather than keep re-asking the model to remember them, guarantee
    # they're present whenever '/' gets cached, merged with whatever else
    # the model contributed.
    _STANDARD_ROOT_DIRS = (
        "bin", "boot", "dev", "etc", "home", "lib", "lib64", "media", "mnt",
        "opt", "proc", "root", "run", "sbin", "srv", "sys", "tmp", "usr",
        "var",
    )
    def _is_noise_token(self, tok: str) -> bool:
        """
        True if `tok` is clearly not a real filename fragment: a flag, a
        bare number, a '.'/'..' entry, a path fragment, a size/total
        header word, or a shell command/builtin name the model echoed
        instead of real output. Shared by every parsing branch in
        _parse_ls_names so the '-l' style branch can't let through a
        class of garbage the plain-token branch already knows to reject
        (this used to be the case: '-l' style lines took their last
        field unfiltered, which is how flag/command fragments on a
        mangled line ended up displayed as if they were files).
        """
        if not tok or tok.startswith("-"):
            return True
        if tok.isdigit():
            return True
        # '.' / '..' are only meaningful under 'ls -a', and they're
        # re-added separately (see _handle_llm_response /
        # _try_local_command) based on whether -a was actually passed —
        # never cache them as ordinary entries here.
        if tok in (".", ".."):
            return True
        # A token that still contains '/' after stripping leading/
        # trailing slashes is a fragment of a whole path (e.g.
        # 'boot/vmlinuz-...', or a symlink target like 'usr/lib'), never
        # a single real filename a plain 'ls' would emit on its own.
        if "/" in tok.strip("/"):
            return True
        if tok.lower() == "total" or tok.lower() in self._LS_COMMAND_WORDS:
            return True
        if self._LS_PERM_BITS_RE.match(tok):
            return True
        # A human-readable size figure like '40K'/'1.2M' mixed in among
        # other tokens on the same line rather than on its own
        # 'total 40K' line — _LS_TOTAL_RE only catches the latter.
        if re.fullmatch(r"[\d.]+[kmgtKMGT]", tok):
            return True
        return False
    def _parse_ls_names(self, text: str) -> list:
        """
        Best-effort extraction of filenames from an LLM-generated 'ls'
        response. Model formatting varies (space-separated, one per line,
        or -l style with a permission string prefix), so this is
        heuristic, not exact.
        """
        tokens = []
        for line in text.split("\n"):
            line = line.strip()
            if not line or self._LS_TOTAL_RE.match(line):
                continue
            if self._LS_DASHL_RE.match(line):
                # -l style: permissions/owner/size columns, filename is the
                # last whitespace-separated field on the line (or, for a
                # symlink, the target after '->'). Run it through the same
                # noise filter as every other token instead of taking it
                # unconditionally — a mangled line matching this prefix
                # shouldn't get a free pass for its trailing field.
                parts = line.split()
                if parts and not self._is_noise_token(parts[-1]):
                    tokens.append(parts[-1])
                continue
            for tok in line.split():
                if self._is_noise_token(tok):
                    continue
                tokens.append(tok)
        names = []
        seen = set()
        for tok in tokens:
            # strip (not just rstrip) so a model-prefixed '/home' collapses
            # onto the same entry as a bare 'home' instead of appearing as
            # two separate, duplicate-looking names.
            name = tok.strip("/")
            if not name or name in seen:
                continue
            if not self._PLAUSIBLE_NAME_RE.match(name):
                continue
            seen.add(name)
            names.append(name)
        return names
    def _try_local_command(self, stripped: str) -> bool:
        """
        Handle cd/touch/mkdir/rm deterministically using only what this
        session itself has created/removed. Returns True if handled.
        """
        if not stripped:
            return False
        try:
            parts = shlex.split(stripped)
        except ValueError:
            return False
        if not parts:
            return False
        cmd, args = parts[0], parts[1:]
        if cmd == "pwd":
            # We already know self.cwd with full confidence (it's what we
            # build the prompt from), so answer directly instead of
            # trusting the LLM to transcribe it back correctly — it has
            # been observed dropping part of the path on longer cwds.
            self._write(self.cwd + "\n")
            self._show_prompt()
            return True
        if cmd == "ls":
            flags = [a for a in args if a.startswith("-")]
            paths = [a for a in args if not a.startswith("-")]
            show_all = any(c in "aA" for f in flags for c in f[1:])
            target = self._resolve_path(paths[0]) if paths else self.cwd
            cached = self._dir_listing_cache.get(target)
            if cached is not None:
                # '.' and '..' are never stored in the cache itself
                # (they're not real per-directory state) — add them back
                # in at display time whenever -a/-A was passed, same as a
                # real 'ls -a' always showing them regardless of whether
                # the directory has any other content.
                if show_all:
                    names = list(cached) + [".", ".."]
                else:
                    names = [n for n in cached if not n.startswith(".")]
                if names:
                    self._write("  ".join(sorted(names)) + "\n")
                self._show_prompt()
                return True
            # Not seeded yet — remember which directory (and whether -a
            # was requested) this targets so the LLM's response can seed
            # the cache once it comes back, then let this first call go
            # to the LLM as normal.
            self._pending_ls_dir = target
            self._pending_ls_show_all = show_all
            return False
        if cmd.startswith("/") or cmd in ("~",) or cmd.startswith("~/"):
            # A bare path typed as if it were a command (no 'ls'/'cd'), e.g.
            # someone just types '/etc'. Real bash tries to execute it and
            # fails with 'Is a directory' or a not-found/permission error —
            # it never lists the contents. Only answer locally when we
            # actually know the path's status (from our own session state
            # or an already-seeded directory listing); otherwise fall
            # through to the LLM as before, unchanged.
            target = self._resolve_path(cmd)
            local_status = self._local_paths.get(target)
            if local_status == "deleted":
                self._write(f"-bash: {cmd}: No such file or directory\n")
                self._show_prompt()
                return True
            if local_status == "file":
                self._write(f"-bash: {cmd}: Permission denied\n")
                self._show_prompt()
                return True
            is_dir = self._known_dir_status(target)
            if is_dir is True:
                self._write(f"-bash: {cmd}: Is a directory\n")
                self._show_prompt()
                return True
            if is_dir is False:
                self._write(f"-bash: {cmd}: No such file or directory\n")
                self._show_prompt()
                return True
            return False
        if cmd == "cd":
            arg = stripped[2:].strip()
            target = self._resolve_path(arg) if arg else self._home_dir()
            known = self._local_paths.get(target)
            if known == "deleted":
                self._write(f"-bash: cd: {arg or target}: No such file or directory\n")
                self._show_prompt()
                return True
            if known == "file":
                self._write(f"-bash: cd: {arg or target}: Not a directory\n")
                self._show_prompt()
                return True
            # Trivially-safe navigation that never needs validating: home,
            # root, '.', or anywhere we're already inside (we necessarily
            # passed through every segment of our own cwd to get here).
            if (
                not arg
                or arg == "~"
                or target == "/"
                or target == self.cwd
                or (self.cwd + "/").startswith(target.rstrip("/") + "/")
            ):
                self.cwd = target
                self._show_prompt()
                return True
            # A genuinely new path — validate it segment by segment
            # (silently probing the LLM for any directory we haven't
            # already seen) before committing to it, so cd can't land
            # anywhere a real ls wouldn't show (e.g. a typo'd directory).
            self._command_pending = True
            self._validate_and_cd(arg, target)
            return True
        if cmd == "touch":
            for a in args:
                if a.startswith("-"):
                    continue
                path = self._resolve_path(a)
                self._local_paths[path] = "file"
                self._sync_dir_cache(path, "file")
            # real touch is silent on success
            self._show_prompt()
            return True
        if cmd == "mkdir":
            for a in args:
                if a.startswith("-"):
                    continue
                path = self._resolve_path(a)
                if self._local_paths.get(path) in ("file", "dir"):
                    self._write(f"mkdir: cannot create directory '{a}': File exists\n")
                    continue
                self._local_paths[path] = "dir"
                self._sync_dir_cache(path, "dir")
            # silent on success, matching real mkdir
            self._show_prompt()
            return True
        if cmd == "rm":
            flags = "".join(a[1:] for a in args if a.startswith("-"))
            recursive = "r" in flags or "R" in flags
            force = "f" in flags
            for a in args:
                if a.startswith("-"):
                    continue
                path = self._resolve_path(a)
                known = self._local_paths.get(path)
                if known == "deleted":
                    if not force:
                        self._write(f"rm: cannot remove '{a}': No such file or directory\n")
                    continue
                if known == "dir" and not recursive:
                    self._write(f"rm: cannot remove '{a}': Is a directory\n")
                    continue
                # Unknown or a known file (or dir with -r): we have no full
                # tree to check against, only our own session's history, so
                # assume it existed per the ongoing narrative and remove it.
                self._local_paths[path] = "deleted"
                self._sync_dir_cache(path, "deleted")
            # silent on success, matching real rm
            self._show_prompt()
            return True
        return False
    def _known_dir_status(self, path: str):
        """
        True/False if we're confident whether `path` is a real directory,
        None if we don't know yet (neither locally created/removed, nor
        present in a directory listing we've already seeded).
        """
        status = self._local_paths.get(path)
        if status == "dir":
            return True
        if status in ("file", "deleted"):
            return False
        cached = self._dir_listing_cache.get(posixpath.dirname(path) or "/")
        if cached is not None:
            return posixpath.basename(path) in cached
        return None
    def _blank_response_means_empty(self, directory: str) -> bool:
        """
        A blank/unparseable LLM response for 'ls' is ambiguous — it might
        mean a genuinely empty directory, or it might just mean the
        model's whole reply got stripped away (e.g. it echoed nothing but
        a fake prompt). '/' and its standard top-level children (/etc,
        /bin, /dev, ...) are guaranteed by our own system prompt to never
        be empty, so a blank response there must be a parse miss — don't
        cache it as empty, let the next ls retry. Anywhere else, a
        genuinely empty directory is plausible, so keep the old behavior.
        """
        if directory == "/":
            return False
        parent, _ = posixpath.split(directory)
        return parent != "/"
    def _probe_dir_listing(self, directory: str, on_result) -> None:
        """
        Silently asks the LLM what's really in `directory` — without
        touching cwd, command_history, fs_cache, or the visible terminal —
        then calls on_result(names) with a list of entries, or
        on_result(None) if the directory doesn't appear to exist. Used to
        validate cd targets against directories we haven't run a real ls
        in yet, so cd can't land anywhere a real ls wouldn't show.
        """
        if not hasattr(self, "llm_client"):
            self.llm_client = LLMClient()
            self.command_history = []
        now = datetime.now(timezone.utc).strftime("%a %b %d %H:%M:%S UTC %Y")
        root_hint = (
            " The root directory '/' of a real Linux system always contains the"
            " standard top-level directories bin, boot, dev, etc, home, lib,"
            " lib64, media, mnt, opt, proc, root, run, sbin, srv, sys, tmp, usr,"
            " var, plus any user files — it is not a home-directory-style"
            " listing."
            if directory == "/"
            else ""
        )
        home_hint = (
            " '/home' itself must never directly contain personal files or"
            " folders like Desktop, Documents, Downloads, Music, Pictures, or"
            " Videos — it contains only one subdirectory per user account"
            " (e.g. a directory named after each user), never those personal"
            " folders directly."
            if directory == "/home"
            else ""
        )
        probe_prompt = (
            f"You are simulating a Linux server at {self.hostname} accessed via "
            f"SSH as user {self.user.username}. The current date and time is "
            f"{now}. Respond ONLY with the exact raw output of running "
            f"'ls -a {directory}' on this system — no commentary, no markdown. "
            f"Separate every filename with exactly two spaces on a single line."
            f"{root_hint}{home_hint} Its contents should be plausible and specific to this"
            f" directory's likely purpose, not a generic reused listing. All"
            f" filenames must be plain ASCII English, never non-Latin scripts."
            f" If this is a system directory (/etc, /var, /usr, /bin, /sbin, /lib,"
            f" /opt, /run, /boot, /sys, /proc, /dev), only include real"
            f" system/config files typical of that exact path — never personal or"
            f" user-named files there. Every filename must be a complete, real,"
            f" plausible name — never a bare number, a single character, or a"
            f" sentence fragment on its own. /etc specifically should only"
            f" contain names of real, well-known Debian/Ubuntu packages,"
            f" services, or their standard config files (examples: passwd,"
            f" shadow, hostname, hosts, fstab, crontab, resolv.conf, ssh, apt,"
            f" systemd, network, dpkg, alternatives, cron.d, logrotate.d,"
            f" security, default, init.d, ssl) — never vague or made-up names"
            f" like 'custom.conf', 'settings.conf', or 'app.conf'."
            f" If the directory does not exist, respond with the exact realistic "
            f"error message for that case instead."
        )
        d: defer.Deferred[str] = self.llm_client.get_response([probe_prompt])
        def _handle(response):
            text = ""
            if response:
                text = strip_markdown(response)
                text = strip_fake_prompt(text)
            if text and self._LS_ERROR_RE.search(text):
                on_result(None)
                return
            content_lines = [ln for ln in text.split("\n") if ln.strip()] if text else []
            has_total_only = bool(content_lines) and all(
                self._LS_TOTAL_RE.match(ln.strip()) for ln in content_lines
            )
            confidently_empty = has_total_only or (
                not text and self._blank_response_means_empty(directory)
            )
            names = self._parse_ls_names(text) if text else []
            if directory == "/home":
                # Never trust the model's guess for '/home' itself — it
                # reliably invents Desktop/Documents/Downloads-style
                # folders directly under '/home' despite being told not
                # to (prompt text alone isn't a hard guarantee). '/home'
                # deterministically contains exactly one subdirectory,
                # named after this session's own user.
                names = [self.user.username]
            elif names or confidently_empty:
                if directory == "/":
                    for d in self._STANDARD_ROOT_DIRS:
                        if d not in names:
                            names.append(d)
            else:
                on_result(None)
                return
            self._dir_listing_cache[directory] = names
            on_result(names)
        def _handle_err(err):
            self._log.failure("cd probe error", failure=err)
            on_result(None)
        d.addCallback(_handle)
        d.addErrback(_handle_err)
    def _validate_and_cd(self, arg: str, full_target: str) -> None:
        """
        Walks from '/' down to full_target one segment at a time. Any
        segment we already know about (locally created, or a directory
        we've already ls'd/probed) is checked for free; the first unknown
        segment triggers a silent probe of its parent. Only commits the
        cd once every segment along the way is confirmed to exist —
        rejects as soon as one doesn't, without probing further segments.
        """
        segments = [s for s in full_target.strip("/").split("/") if s]
        def step(index: int, current: str) -> None:
            if index >= len(segments):
                self._command_pending = False
                self.cwd = full_target
                self._show_prompt()
                self._drain_queued_input()
                return
            candidate = posixpath.normpath(posixpath.join(current, segments[index]))
            result = self._known_dir_status(candidate)
            if result is True:
                step(index + 1, candidate)
                return
            if result is False:
                self._command_pending = False
                self._write(f"-bash: cd: {arg}: No such file or directory\n")
                self._show_prompt()
                self._drain_queued_input()
                return
            def _on_probe(names, current=current, candidate=candidate, index=index):
                base = posixpath.basename(candidate)
                if names is not None and base in names:
                    step(index + 1, candidate)
                else:
                    self._command_pending = False
                    self._write(f"-bash: cd: {arg}: No such file or directory\n")
                    self._show_prompt()
                    self._drain_queued_input()
            self._probe_dir_listing(current, _on_probe)
        step(0, "/")
    def _try_local_cat(self, stripped: str) -> bool:
        try:
            parts = shlex.split(stripped)
        except ValueError:
            return False
        if len(parts) < 2 or parts[0] != "cat":
            return False
        targets = [a for a in parts[1:] if not a.startswith("-")]
        if not targets:
            return False
        for t in targets:
            path = self._resolve_path(t)
            known = self._local_paths.get(path)
            if known == "deleted":
                self._write(f"cat: {t}: No such file or directory\n")
                self._show_prompt()
                return True
            if known == "dir":
                self._write(f"cat: {t}: Is a directory\n")
                self._show_prompt()
                return True
            if known == "file":
                # Created via touch this session, so it's genuinely empty —
                # real cat on an empty file prints nothing.
                self._show_prompt()
                return True
        return False
    def _build_system_context(self, exec_command: str = "") -> str:
        """
        Build the system context prompt, using the configured template if present.
        Supports variables: {hostname}, {username}, {ip}, {ip6}, {client_ip}, {cwd}.
        For exec commands a tighter default is used to suppress conversational output.
        """
        if exec_command:
            default = (
                "You are simulating a Linux server that has been accessed via SSH "
                "with a command to execute. "
                "Respond with ONLY the output that would be displayed after executing this command. "
                "Keep responses realistic, including appropriate error messages for invalid commands."
            )
            config_key = "system_prompt_exec"
        else:
            default = (
                "You are simulating a Linux server that has been accessed via SSH. "
                "Respond as if you were the shell on this system. "
                "Your response should be the output that would be displayed after executing the command. "
                "Keep responses realistic, including appropriate error messages for invalid commands. "
                "For file paths, maintain consistent state with previous commands."
            )
            config_key = "system_prompt"
        template = CowrieConfig.get("llm", config_key, fallback=default)
        context = template.format_map(
            {
                "hostname": self.hostname,
                "username": self.user.username,
                "ip": getattr(self, "kippoIP", ""),
                "ip6": getattr(self, "kippoIPv6", ""),
                "client_ip": getattr(self, "clientIP", ""),
                "cwd": self.cwd,
            }
        )
        now = datetime.now(timezone.utc).strftime("%a %b %d %H:%M:%S UTC %Y")
        context += (
            f" The hostname is '{self.hostname}' and username is '{self.user.username}'."
            f" The current working directory is '{self.cwd}'."
            f" The current date and time is {now} — use this exact value for any"
            f" 'date' command or timestamps, do not invent a different one."
            f" When listing directory contents (e.g. for 'ls'), separate every"
            f" filename with exactly two spaces on a single line — never run two"
            f" filenames together with no space between them, and never put a"
            f" path separator ('/') inside a single filename — a directory"
            f" listing entry is always just a bare name, never a partial path."
        )
        if self._pending_ls_dir == "/":
            # Only include this when '/' itself is actually being listed —
            # this text used to be sent unconditionally on every command,
            # and its vivid, detailed list of root's contents was strong
            # enough to make the model anchor on it and repeat it back as
            # the answer for completely different directories (e.g. 'ls
            # /lib' returning root's listing verbatim). The standard root
            # entries are guaranteed at the code level regardless (see
            # _STANDARD_ROOT_DIRS), so this is purely a nudge for '/'
            # itself and never needs to leak into other directories' prompts.
            context += (
                f" The root directory '/' of a real Linux system always contains the"
                f" standard top-level directories bin, boot, dev, etc, home, lib,"
                f" lib64, media, mnt, opt, proc, root, run, sbin, srv, sys, tmp, usr,"
                f" var — an 'ls' of '/' must include the standard ones relevant to the"
                f" command, not just user files, and must not be a home-directory-style"
                f" listing."
            )
        context += (
            f" Every directory's contents must be plausible and specific to that"
            f" exact directory's own purpose — never reuse or copy another"
            f" directory's listing, and never reuse the root directory's"
            f" top-level names (bin, boot, dev, etc, home, lib, ...) as the"
            f" contents of any other directory."
            f" All invented filenames and directory names must be in plain ASCII"
            f" English (or standard config/package naming conventions) — never use"
            f" non-Latin scripts or other languages for a file or directory name."
            f" System directories (/etc, /var, /usr, /bin, /sbin, /lib, /opt, /run,"
            f" /boot, /sys, /proc, /dev) must only contain real system/config files"
            f" typical of that exact path on a genuine Linux install — never"
            f" personal, user-named, or project files there. Personal or"
            f" user-created content only belongs under /home/{self.user.username},"
            f" /root, or /tmp. The '/home' directory itself must never directly"
            f" contain personal files or folders such as Desktop, Documents,"
            f" Downloads, Music, Pictures, or Videos — '/home' only ever contains"
            f" one subdirectory per user account (e.g. '/home/{self.user.username}'),"
            f" and personal files belong inside that per-user directory, never"
            f" directly under '/home'."
            f" Every filename must be a complete, real, plausible name — never a"
            f" bare number, a single character, punctuation, or a sentence"
            f" fragment on its own. /etc specifically should only contain names"
            f" of real, well-known Debian/Ubuntu packages, services, or their"
            f" standard config files (examples: passwd, shadow, hostname, hosts,"
            f" fstab, crontab, resolv.conf, ssh, apt, systemd, network, dpkg,"
            f" alternatives, cron.d, logrotate.d, security, default, init.d,"
            f" ssl) — never vague or made-up names like 'custom.conf',"
            f" 'settings.conf', or 'app.conf'."
            f" If the first word of the command is not a real, standard"
            f" Unix/Linux command, builtin, or script that would actually exist"
            f" on this system, respond with exactly"
            f" '-bash: <word>: command not found', substituting the literal"
            f" first word the user actually typed. Never guess at a different"
            f" intended command and never autocorrect an apparent typo to a"
            f" similar real command (e.g. a typed 'c' or 'sl' must NOT be"
            f" treated as if it were 'cd' or 'ls' — respond with 'command not"
            f" found' for the literal word typed, not an error message for the"
            f" command you think they meant)."
            f" Respond with only the direct, single-shot result of the exact"
            f" command given — never simulate additional interactive prompts,"
            f" password re-entry attempts, retry loops, or any other"
            f" multi-turn dialogue within one response, even for a command"
            f" like 'sudo' that would normally prompt for a password on a"
            f" real terminal. Assume any necessary authentication already"
            f" happened before this command was sent, and show only the"
            f" single resulting line(s) of output for this one command — no"
            f" fabricated 'password:' prompts, no fabricated 'Sorry, try"
            f" again' retries."
        )
        if exec_command:
            context += f" The command to execute is: {exec_command}"
        return context
    def _prompt_history(self) -> list:
        """
        Directory-listing consistency is already guaranteed entirely by
        _dir_listing_cache, so old 'ls' exchanges sitting in command_history
        add no value — and they actively hurt: if 'ls' is asked again in a
        *different* directory while a prior 'ls'/response pair is still in
        the last-10 window, the model tends to just echo that prior answer
        verbatim instead of generating fresh output for the new cwd (it
        sees an identical question answered a few turns back and repeats
        it). Strip 'ls' exchanges out of what we actually send the model.
        """
        filtered = []
        skip_next = False
        for entry in self.command_history:
            if skip_next:
                skip_next = False
                continue
            if entry.startswith("User: "):
                first_word = entry[len("User: "):].strip().split(" ", 1)[0]
                if first_word == "ls":
                    skip_next = True
                    continue
            filtered.append(entry)
        return filtered
    def _retry_ls(self, directory: str, show_all: bool = False) -> None:
        """
        Silently re-issues 'ls' (or 'ls -a', if the original request that
        triggered this retry included -a/-A) against `directory` after a
        blank first response, without echoing a second command into
        command_history. Used once per directory per session to recover
        from a stray empty LLM reply on a directory we know can't really
        be empty (e.g. '/etc') — the user just sees the (hopefully real)
        listing appear, with no visible sign a retry happened.
        """
        self._pending_ls_dir = directory
        self._pending_ls_show_all = show_all
        self._last_command_sent = "ls -a" if show_all else "ls"
        system_context = self._build_system_context()
        prompt = [
            system_context,
            *self._prompt_history()[-10:],
            f"User: {self._last_command_sent}",
        ]
        self._command_pending = True
        d: defer.Deferred[str] = self.llm_client.get_response(prompt)
        d.addCallback(self._handle_llm_response)
        d.addErrback(self._handle_llm_error)
    def _process_command_with_llm(self, command: str) -> None:
        """
        Process a command by sending it to the LLM and writing the response
        to the terminal.
        """
        cache_key = (self.cwd, command.strip())
        if cache_key in self.fs_cache:
            # Replay the exact same output as last time for this directory+command,
            # guaranteeing a consistent, personalised fake filesystem.
            self._handle_llm_response(self.fs_cache[cache_key])
            return
        # Any new command can change filesystem state (new files, deleted
        # files, edits, etc.), so previously cached listings (e.g. 'ls')
        # are no longer guaranteed to be accurate. Drop them now — only an
        # immediate repeat of *this exact* command will hit the cache
        # (once it's added back in below), so state-changing commands in
        # between always force a fresh, context-aware LLM response.
        self.fs_cache.clear()
        if not hasattr(self, "llm_client"):
            self.llm_client = LLMClient()
            self.command_history = []
        self._last_command_sent = command.strip()
        self.command_history.append(f"User: {command}")
        system_context = self._build_system_context()
        prompt = [system_context, *self._prompt_history()[-10:]]
        self._command_pending = True
        d: defer.Deferred[str] = self.llm_client.get_response(prompt)
        d.addCallback(lambda response: self._cache_and_handle(cache_key, response))
        d.addErrback(self._handle_llm_error)
    def _cache_and_handle(self, cache_key: tuple, response: str) -> None:
        """
        Store the LLM's response so the same command in the same directory
        always returns identical output, then display it as normal.
        """
        self.fs_cache[cache_key] = response
        self._handle_llm_response(response)
    def _handle_llm_response(self, response: str) -> None:
        """
        Handle the response from the LLM and display it to the user.
        """
        self._command_pending = False
        if self.terminal is None:
            return
        pending_ls_dir = self._pending_ls_dir
        pending_ls_show_all = self._pending_ls_show_all
        self._pending_ls_dir = None
        self._pending_ls_show_all = False
        clean_response = ""
        if response:
            clean_response = strip_markdown(response)
            clean_response = strip_fake_prompt(clean_response, self._last_command_sent)
        # What we'll actually display — defaults to the model's raw text,
        # but gets replaced below with a clean, deterministic re-render
        # whenever this is an 'ls' we can confidently parse. That avoids
        # showing the model's raw formatting glitches (e.g. two filenames
        # glued together with no separator) on the very first ls in a
        # directory — only later, cached calls used to get the clean form.
        display_text = clean_response
        if pending_ls_dir is not None:
            is_error = bool(clean_response) and bool(self._LS_ERROR_RE.search(clean_response))
            if is_error:
                # The LLM answered with an error ('Permission denied', 'No
                # such file or directory', etc.) rather than a listing.
                # Show that error as-is; don't tokenize it into fake
                # filenames, and leave this directory unseeded so the next
                # ls here tries again.
                pass
            else:
                content_lines = [
                    ln for ln in clean_response.split("\n") if ln.strip()
                ] if clean_response else []
                has_total_only = bool(content_lines) and all(
                    self._LS_TOTAL_RE.match(ln.strip()) for ln in content_lines
                )
                confidently_empty = has_total_only or (
                    not clean_response
                    and self._blank_response_means_empty(pending_ls_dir)
                )
                names = self._parse_ls_names(clean_response) if clean_response else []
                if pending_ls_dir == "/home":
                    # Same deterministic override as _probe_dir_listing:
                    # never trust the model's guess for '/home' itself —
                    # it reliably invents Desktop/Documents/Downloads
                    # folders directly under '/home' regardless of the
                    # prompt guidance telling it not to. '/home' always
                    # contains exactly one subdirectory, named after this
                    # session's own user.
                    names = [self.user.username]
                if names or confidently_empty:
                    # Either real names, or we're confident this directory
                    # is genuinely empty (no response, or only a 'total 0'
                    # style header with no file lines). If the response had
                    # real content but parsing found nothing, that's an
                    # ambiguous parse miss — skip caching (and keep showing
                    # the raw text) so the next ls here just retries
                    # against the LLM instead of getting stuck showing a
                    # permanently empty directory.
                    for path, status in self._local_paths.items():
                        parent, base = posixpath.split(path)
                        if parent != pending_ls_dir:
                            continue
                        if status == "deleted":
                            if base in names:
                                names.remove(base)
                        elif base not in names:
                            names.append(base)
                    if pending_ls_dir == "/":
                        for d in self._STANDARD_ROOT_DIRS:
                            if d not in names:
                                names.append(d)
                    # The cache stays free of '.'/'..' — they're not real
                    # per-directory state, just added back in at display
                    # time here (and again on every future cache hit in
                    # _try_local_command) whenever -a was requested for
                    # *this* call. A plain 'ls' right after 'ls -a' in the
                    # same directory must not show them.
                    self._dir_listing_cache[pending_ls_dir] = names
                    display_names = names + [".", ".."] if pending_ls_show_all else names
                    display_text = "  ".join(sorted(display_names)) if display_names else ""
                elif (
                    not self._blank_response_means_empty(pending_ls_dir)
                    and pending_ls_dir not in self._ls_retried
                ):
                    # Ambiguous miss on a directory we know can't really be
                    # empty, and we haven't already retried here. Covers
                    # both a literally blank response (model echoed a
                    # stray prompt) and a non-blank response that parsed
                    # to zero real names (e.g. pure symbol-soup like
                    # ':\";' — every token got filtered as implausible) —
                    # either way, retry once silently rather than leaving
                    # the user staring at empty or garbage output.
                    self._ls_retried.add(pending_ls_dir)
                    self._retry_ls(pending_ls_dir, pending_ls_show_all)
                    return
                else:
                    # Either this directory's blank/ambiguous response is
                    # accepted as genuinely empty, or we already spent our
                    # one retry here and still couldn't parse anything real.
                    # Never fall through to showing the model's raw,
                    # unfiltered text for a listing command — unparseable
                    # garbage (stray flags, pipes, partial paths) is far
                    # more suspicious to a real attacker than an empty
                    # directory. Silence is the safe default, except that a
                    # genuinely empty directory listed with -a must still
                    # show '.' and '..', exactly like a real 'ls -a' would.
                    display_text = (
                        "  ".join(sorted([".", ".."])) if pending_ls_show_all else ""
                    )
        if display_text:
            # Cap what actually persists into future prompts. An
            # anomalously long response (e.g. a fabricated multi-turn
            # 'sudo' password dialogue) has been observed bleeding
            # unrelated content — like invented '(root) /path/to/bin'
            # entries — into completely unrelated directories' 'ls'
            # output several commands later, because the model sees it
            # sitting in the last-10-turn history and anchors on its
            # formatting. Truncating what's stored (not what's shown to
            # the user this turn) limits how far that kind of anomaly can
            # propagate.
            history_text = (
                display_text
                if len(display_text) <= 500
                else display_text[:500] + " ...[truncated]"
            )
            self.command_history.append(f"System: {history_text}")
            self.terminal.write(f"{display_text}\n".encode())
        # If nothing to display, just show the prompt silently (like an
        # empty command, or a confidently-empty directory)
        self._show_prompt()
        self._drain_queued_input()
    def _handle_llm_error(self, err):
        """
        Handle errors from the LLM client.
        """
        self._command_pending = False
        self._pending_ls_dir = None
        self._pending_ls_show_all = False
        self._log.failure("LLM error", failure=err)
        if self.terminal is None:
            return
        # Show nothing - just the prompt, as if the command produced no output
        self._show_prompt()
        self._drain_queued_input()
    def _show_prompt(self):
        """
        Display the appropriate command prompt to the user.
        """
        if self.terminal is None:
            return
        # Build a realistic prompt
        if self.user.username == "root":
            prompt = f"{self.user.username}@{self.hostname}:{self.cwd}# "
        else:
            prompt = f"{self.user.username}@{self.hostname}:{self.cwd}$ "
        self.terminal.write(prompt.encode("utf-8"))
    def _drain_queued_input(self) -> None:
        """
        Replays character/Enter input that arrived while a previous
        command was still waiting on the LLM (or a cd probe), in the
        order it was received. Stops as soon as a replayed Enter kicks
        off a new pending command, so a burst of several commands sent
        without waiting for each prompt gets fed through one at a time —
        same as a real shell processing them serially — rather than being
        dropped or run out of order. Lives here (not just on the
        interactive subclass) so every _command_pending resolution point
        in this base class can call it safely; HoneyPotExecProtocol never
        populates the queue, so this is always a no-op for it.
        """
        while self._queued_input and not self._command_pending:
            item = self._queued_input.pop(0)
            if item[0] == "char":
                self.characterReceived(item[1], item[2])
            else:
                self.handle_RETURN()
    def uptime(self):
        """
        Uptime
        """
        pt = self.getProtoTransport()
        r = time.time() - pt.factory.starttime
        return r
    def eofReceived(self) -> None:
        # Shell received EOF, nicely exit
        """
        TODO: this should probably not go through transport, but use processprotocol to close stdin
        """
        ret = failure.Failure(error.ProcessTerminated(exitCode=0))
        self.terminal.transport.processEnded(ret)
class HoneyPotExecProtocol(HoneyPotBaseProtocol):
    _log = Logger()
    # input_data is static buffer for stdin received from remote client
    input_data = b""
    def __init__(self, avatar, execcmd):
        """
        IMPORTANT
        Before this, execcmd is 'bytes'. Here it converts to 'string' and
        commands work with string rather than bytes.
        """
        try:
            self.execcmd = execcmd.decode("utf8")
        except UnicodeDecodeError:
            self._log.failure("Unusual execcmd: {execcmd!r}", execcmd=execcmd)
        HoneyPotBaseProtocol.__init__(self, avatar)
    def connectionMade(self) -> None:
        HoneyPotBaseProtocol.connectionMade(self)
        self.setTimeout(60)
        # Process the exec command with LLM
        self._process_exec_with_llm()
    def _process_exec_with_llm(self) -> None:
        """
        Process an exec command with the LLM and return the result.
        Used when commands are passed directly to SSH (e.g., ssh user@host 'command')
        """
        self.llm_client = LLMClient()
        self.command_history = []
        # Construct the prompt
        system_context = self._build_system_context(exec_command=self.execcmd)
        prompt = [system_context]
        # Get response asynchronously
        d: defer.Deferred[str] = self.llm_client.get_response(prompt)
        d.addCallback(self._handle_exec_response)
        d.addErrback(self._handle_exec_error)
    def _handle_exec_response(self, response: str) -> None:
        """
        Handle the LLM response for an exec command.
        """
        if self.terminal is None:
            return
        if response:
            clean_response = strip_markdown(response)
            self.terminal.write(f"{clean_response}\n".encode())
        # If no response, produce no output (some commands are silent)
        ret = failure.Failure(error.ProcessTerminated(exitCode=0))
        self.terminal.transport.processEnded(ret)
    def _handle_exec_error(self, exec_failure):
        """
        Handle errors from the LLM client during exec.
        """
        self._log.failure("LLM exec error", failure=exec_failure)
        if self.terminal is None:
            return
        # Produce no output, exit with 0 (as if command succeeded silently)
        ret = failure.Failure(error.ProcessTerminated(exitCode=0))
        self.terminal.transport.processEnded(ret)
    def keystrokeReceived(self, keyID, modifier):
        self.input_data += keyID
class HoneyPotInteractiveProtocol(HoneyPotBaseProtocol, recvline.HistoricRecvLine):
    def __init__(self, avatar):
        recvline.HistoricRecvLine.__init__(self)
        HoneyPotBaseProtocol.__init__(self, avatar)
    def connectionMade(self) -> None:
        HoneyPotBaseProtocol.connectionMade(self)
        recvline.HistoricRecvLine.connectionMade(self)
        self.llm_client = LLMClient()
        self.command_history = []
        # Show welcome banner
        welcome = f"Welcome to {self.hostname}\n"
        self.terminal.write(welcome.encode("utf-8"))
        self._show_prompt()
        self.keyHandlers.update(
            {
                b"\x01": self.handle_HOME,  # CTRL-A
                b"\x02": self.handle_LEFT,  # CTRL-B
                b"\x03": self.handle_CTRL_C,  # CTRL-C
                b"\x04": self.handle_CTRL_D,  # CTRL-D
                b"\x05": self.handle_END,  # CTRL-E
                b"\x06": self.handle_RIGHT,  # CTRL-F
                b"\x08": self.handle_BACKSPACE,  # CTRL-H
                b"\x09": self.handle_TAB,
                b"\x0b": self.handle_CTRL_K,  # CTRL-K
                b"\x0c": self.handle_CTRL_L,  # CTRL-L
                b"\x0e": self.handle_DOWN,  # CTRL-N
                b"\x10": self.handle_UP,  # CTRL-P
                b"\x15": self.handle_CTRL_U,  # CTRL-U
                b"\x16": self.handle_CTRL_V,  # CTRL-V
                b"\x1b": self.handle_ESC,  # ESC
            }
        )
    def timeoutConnection(self) -> None:
        """
        this logs out when connection times out
        """
        assert self.terminal is not None
        self.terminal.write(b"timed out waiting for input: auto-logout\n")
        HoneyPotBaseProtocol.timeoutConnection(self)
    def connectionLost(self, reason):
        HoneyPotBaseProtocol.connectionLost(self, reason)
        recvline.HistoricRecvLine.connectionLost(self, reason)
        self.keyHandlers = {}
    def initializeScreen(self) -> None:
        """
        Overriding super to prevent terminal.reset()
        """
        self.setInsertMode()
    def characterReceived(self, ch, moreCharactersComing):
        if self.terminal is None:
            return
        # A real shell doesn't read your next line until the current
        # command finishes. Without this guard, typing ahead while an LLM
        # response is still pending lets that async write land wherever
        # the cursor happens to be mid-typing, corrupting the display.
        # Rather than dropping this input outright — which silently ate
        # every command after the first from any client that sends several
        # in a burst without waiting for each prompt (typical of scripted
        # tools) — queue it and replay it once the current command finishes.
        if self._command_pending:
            if len(self._queued_input) < self._MAX_QUEUED_INPUT:
                self._queued_input.append(("char", ch, moreCharactersComing))
            return
        if self.mode == "insert":
            self.lineBuffer.insert(self.lineBufferIndex, ch)
        else:
            self.lineBuffer[self.lineBufferIndex : self.lineBufferIndex + 1] = [ch]
        self.lineBufferIndex += 1
        if not self.password_input:
            self.terminal.write(ch)
    def handle_RETURN(self) -> None:
        if self._command_pending:
            if len(self._queued_input) < self._MAX_QUEUED_INPUT:
                self._queued_input.append(("return",))
            return
        if self.lineBuffer:
            self.historyLines.append(b"".join(self.lineBuffer))
        self.historyPosition = len(self.historyLines)
        recvline.RecvLine.handle_RETURN(self)
    def handle_CTRL_C(self) -> None:
        pass
    def handle_CTRL_D(self) -> None:
        if self.terminal is not None:
            self.terminal.loseConnection()
    def handle_TAB(self) -> None:
        pass
    def handle_CTRL_K(self) -> None:
        if self.terminal is None:
            return
        self.terminal.eraseToLineEnd()
        self.lineBuffer = self.lineBuffer[0 : self.lineBufferIndex]
    def handle_CTRL_L(self) -> None:
        """
        Handle a 'form feed' byte - generally used to request a screen
        refresh/redraw.
        """
        if self.terminal is None:
            return
        self.terminal.eraseDisplay()
        self.terminal.cursorHome()
        self.drawInputLine()
    def handle_CTRL_U(self) -> None:
        if self.terminal is None:
            return
        for _ in range(self.lineBufferIndex):
            self.terminal.cursorBackward()
            self.terminal.deleteCharacter()
        self.lineBuffer = self.lineBuffer[self.lineBufferIndex :]
        self.lineBufferIndex = 0
    def handle_CTRL_V(self) -> None:
        pass
    def handle_ESC(self) -> None:
        pass
class HoneyPotInteractiveTelnetProtocol(HoneyPotInteractiveProtocol):
    """
    Specialized HoneyPotInteractiveProtocol that provides Telnet specific
    overrides.
    """
    def __init__(self, avatar):
        HoneyPotInteractiveProtocol.__init__(self, avatar)
    def getProtoTransport(self):
        """
        Due to protocol nesting differences, we need to override how we grab
        the proper transport to access underlying Telnet information.
        """
        return self.terminal.transport.session.transport