# AI-Generative SSH Honeypot (Cowrie + LLM)

An SSH honeypot built on the open-source [Cowrie](https://github.com/cowrie/cowrie) project, extended with a local LLM backend (Ollama) so the emulated shell generates realistic, on-the-fly command output instead of a fixed, scripted filesystem. Deployed on a Raspberry Pi behind a reverse-tunnel relay to an Oracle Cloud VPS, so it's reachable from the public internet without exposing a home IP directly.

## Architecture

- **Cowrie** (`server.py`, `protocol.py`, `fs.py`, `honeyfs.py`, `pwd.py`) handles the SSH transport, fake shell, and login capture. `protocol.py` is patched to route unknown commands through an `LLMClient` instead of a static emulated filesystem, so the honeypot can plausibly respond to commands it was never explicitly scripted for.
- **LLM backend**: a locally-hosted Ollama model generates realistic command output on demand, with a system prompt (see `cowrie.cfg`) that constrains it to raw terminal output only, blocks prompt-injection attempts embedded in attacker input, and personalises fake files/output per session.
- **Reverse-tunnel relay**: the Pi has no public IP, so it tunnels out to an Oracle Cloud VPS, which relays incoming SSH traffic back down via HAProxy's PROXY protocol — this is what lets the honeypot see the attacker's real source IP instead of the tunnel's own address.
- **Monitoring**: `cowrie_dashboard.py` and `cowrie_live_tracker.py` provide live session monitoring; `cowrie_report.py` and `analyze_sessions.py` turn raw logs into structured session reports (the latter also does basic clustering of attacker behaviour with scikit-learn).

## The hybrid layer (`hybrid/`)

Almost all of the real traffic turned out to be scanners running honeypot-detection checks, not people typing. A small local model answers those checks inconsistently, so `hybrid/hybrid.py` answers the common commands deterministically from one consistent fake machine and only falls back to the LLM for what it can't answer. It never executes attacker input. See [`hybrid/README.md`](hybrid/README.md).

Each log line records which part answered (`hybrid` or `llm`), so the two can be compared.

## The PROXY-protocol bug

For most of the deployment, every session logged `src_ip: 127.0.0.1` instead of the attacker's real address — the HAProxy PROXY-protocol wrapper (`cowrie.cfg`: `listen_endpoints = haproxy:...`) was losing the real IP on `connectionMade()`, before Cowrie ever saw it. `patch_transport_proxy_ip.py` and `patch_transport_connectionlost.py` fix this by reading the real peer address out of the PROXY-protocol wrapper directly. After the fix went live, real attacker IPs started showing up correctly in the logs.

## Real, validated traffic

Once the fix was confirmed working, the first ~40 hours of clean logging captured (an early snapshot, not current totals):

- **7,683 real attacker sessions** from **153 distinct source IPs**, spanning countries across Asia, Europe and North America
- A single full day (2026-08-10) alone: **5,874 sessions**
- Client fingerprints consistent with real internet-wide scanning: `SSH-2.0-Go` (automated scanning frameworks), `ZGrab SSH Survey`, `OpenSSH-keyscan`, plus manual tools like PuTTY and paramiko
- Top attempted usernames: `root`, `admin`, `user`, `ubuntu`, `test`, `deploy` — top passwords: `123456`, `123`, `1234`, `password` — textbook credential-stuffing wordlists

Before the fix, logs still captured real attack *patterns* (same wordlists, same client signatures) even though the source IP was masked to loopback — the honeypot itself was working throughout, only the IP attribution was broken.

## Building and running

This depends on the [Cowrie](https://github.com/cowrie/cowrie) framework being installed (`pip install -r <cowrie's own requirements>`) plus a running [Ollama](https://ollama.com) instance for the LLM backend. `cowrie.cfg` holds the full configuration, including the LLM system prompt and the HAProxy listen endpoint. `server.py` is Cowrie's entry point.

## Configuration

Host-specific values are placeholders: `OLLAMA_HOST` in `cowrie.cfg`, and `analyze_sessions.py` reads `COWRIE_PI_HOST`, `COWRIE_PI_USER`, `COWRIE_PI_LOG` and `COWRIE_PI_KEY` from the environment. The AbuseIPDB key is passed on the command line (`--abuseipdb-key`) and is never stored in the repo.

## License

Original work (LLM integration, PROXY-protocol patches, hybrid layer, dashboard, monitoring and analysis tooling) is MIT-licensed, see [`LICENSE`](LICENSE). `server.py`, `protocol.py`, `fs.py`, `honeyfs.py`, `honeypot.py` and `pwd.py` originate from the Cowrie project (BSD-3-Clause, (c) Upi Tamminen and Michel Oosterhof) and keep their original licence headers; `protocol.py` is modified here to add LLM-backed command handling.
