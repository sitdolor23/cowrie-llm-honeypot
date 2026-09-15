#!/usr/bin/env python3
"""
patch_transport_proxy_ip.py

One-shot patch for src/cowrie/ssh/transport.py: moves the src_ip / self.events
capture out of connectionMade() and into the first call of dataReceived().

Why: when a connection arrives through Twisted's HAProxy PROXY-protocol
wrapper (cowrie.cfg listen_endpoints = haproxy:...), connectionMade() fires
immediately on TCP accept, before the PROXY header has been read and parsed.
At that point transport.getPeer() always returns the wrapper's own
underlying peer (e.g. the reverse tunnel's loopback hop), not the real
client IP from the header -- so every session got logged as 127.0.0.1
regardless of the actual attacker's address. dataReceived() only runs after
the wrapper has finished parsing the header, so capturing there is correct
in both proxied and plain (non-proxied) setups.

Run on the Pi:
    python3 patch_transport_proxy_ip.py ~/cowrie/src/cowrie/ssh/transport.py

Makes a .bak copy before writing, and aborts cleanly (no changes written) if
either expected block isn't found exactly once -- e.g. if the file has
already been patched, or doesn't match the expected version.
"""
import shutil
import sys

OLD_CONNECTION_MADE = '''        self.transportId = uuid.uuid4().hex[:12]
        src_ip: str = self.transport.getPeer().host

        ipv4_search = self.ipv4rex.search(src_ip)
        if ipv4_search is not None:
            src_ip = ipv4_search.group(1)

        self.events = transport_events(
            self.factory,
            self.transport,
            session=self.transportId,
            protocol="ssh",
            src_ip=src_ip,
        )

        self.transport.write(self.ourVersionString + b"\\r\\n")'''

NEW_CONNECTION_MADE = '''        self.transportId = uuid.uuid4().hex[:12]

        self.transport.write(self.ourVersionString + b"\\r\\n")'''

OLD_DATA_RECEIVED = '''        @type data: C{str}
        """
        self.buf = self.buf + data
        if not self.gotVersion:'''

NEW_DATA_RECEIVED = '''        @type data: C{str}
        """
        if self.events is None:
            # Captured here rather than in connectionMade(): when this
            # connection is wrapped by Twisted's HAProxy PROXY-protocol
            # endpoint (cowrie.cfg listen_endpoints = haproxy:...),
            # connectionMade() fires immediately on TCP accept, before the
            # PROXY header has been read and parsed, so transport.getPeer()
            # at that point always returns the wrapper's own underlying
            # peer (e.g. the reverse tunnel's local loopback hop) rather
            # than the real client address from the header. dataReceived()
            # only runs after the wrapper has finished parsing the header,
            # so capturing the source IP here is correct in both proxied
            # and plain (non-proxied) setups.
            src_ip: str = self.transport.getPeer().host

            ipv4_search = self.ipv4rex.search(src_ip)
            if ipv4_search is not None:
                src_ip = ipv4_search.group(1)

            self.events = transport_events(
                self.factory,
                self.transport,
                session=self.transportId,
                protocol="ssh",
                src_ip=src_ip,
            )

        self.buf = self.buf + data
        if not self.gotVersion:'''


def apply_one(text, old, new, label):
    count = text.count(old)
    if count != 1:
        print(f"ABORT: expected exactly 1 occurrence of the {label} block, found {count}.")
        print("No changes written. Paste the file contents back for a manual diff.")
        sys.exit(1)
    return text.replace(old, new)


def main():
    if len(sys.argv) != 2:
        print("Usage: python3 patch_transport_proxy_ip.py <path to transport.py>")
        sys.exit(1)
    path = sys.argv[1]

    with open(path, encoding="utf-8") as f:
        original = f.read()

    patched = apply_one(original, OLD_CONNECTION_MADE, NEW_CONNECTION_MADE, "connectionMade")
    patched = apply_one(patched, OLD_DATA_RECEIVED, NEW_DATA_RECEIVED, "dataReceived")

    backup_path = path + ".bak"
    shutil.copyfile(path, backup_path)
    with open(path, "w", encoding="utf-8") as f:
        f.write(patched)

    print(f"Patched successfully. Backup saved to {backup_path}")


if __name__ == "__main__":
    main()
