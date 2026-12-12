# Hybrid shell layer

`hybrid.py` sits between Cowrie's shell and the LLM. It answers the commands that
internet scanners actually send **deterministically**, and only hands a command to the
LLM when nothing in the layer can answer it.

## Why it exists

Early traffic was almost entirely bots running consistency checks ("is this a real
machine or a honeypot?") rather than people typing. A small local model answers those
checks inconsistently, which is exactly what the scanner is looking for. The hybrid layer
makes the fake machine behave like one machine every time.

## How it works

- **Never executes attacker input.** Every command is matched against handlers and
  answered from a fake machine state; nothing is run on the host.
- `run()` returns a string (answer), `''` (silent success) or `None` (fall back to the LLM).
- **One consistent fake machine:** fixed hostname, boot time, kernel, CPU and process
  list, with values derived from a hash of the input so repeated commands give identical
  output across sessions.
- Emulates the commands scanners use: `uname`, `id`, `uptime`, `date`, `last`, `lastlog`,
  `hostnamectl`, `ps`, `ls -la` (with realistic link counts), `/proc` reads, `auth.log`
  and `syslog`, plus bait files under `/opt/app` and `/root`.
- Each logged answer records its source (`hybrid` vs `llm`) so the two can be compared.

## Using it

This file is installed inside Cowrie as `src/cowrie/llm/hybrid.py` and called from the
LLM backend before a command is sent to the model. The wiring depends on your Cowrie
version, so read `run()` and the handler tables before adapting it. The hardcoded
addresses and credentials in the file are **fake bait**, not real hosts.

This is the version running on the live honeypot at the time of writing.
