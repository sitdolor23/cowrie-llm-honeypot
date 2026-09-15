#!/usr/bin/env python3
"""
patch_transport_connectionlost.py

One-shot patch for src/cowrie/ssh/transport.py: guards the explicit
self.transport.connectionLost(reason) call in HoneyPotSSHTransport's own
connectionLost() method.

Why: when cowrie runs behind Twisted's HAProxy PROXY-protocol wrapper
(cowrie.cfg listen_endpoints = haproxy:...), self.transport is the
HAProxyProtocolWrapper. That wrapper's own connectionLost() is what calls
INTO cowrie's connectionLost() in the first place (wrapper.connectionLost()
-> self.wrappedProtocol.connectionLost() -> here). cowrie's code then turns
around and calls self.transport.connectionLost(reason) again -- i.e. calls
the wrapper's connectionLost() a second time. The wrapper's connectionLost()
unconditionally calls self.factory.unregisterProtocol(self), which does
`del self.protocols[p]` -- fine the first time, but the entry is already
gone by the second call, so it raises KeyError. Twisted logs this as an
"Unhandled Error" with a ~25-line traceback, once per connection close.

This isn't a Twisted bug -- it's cowrie re-invoking a wrapper's teardown
that already ran. The call is a no-op-ish re-notification that this
codebase doesn't appear to depend on for its own cleanup (setTimeout and
the base class's connectionLost already ran above it), so it's safe to
swallow any exception it raises rather than removing it outright (in case
some non-wrapped/plain-TCP deployment relies on it doing something benign).

Run on the Pi:
    python3 patch_transport_connectionlost.py ~/cowrie/src/cowrie/ssh/transport.py

Makes a .bak copy before writing, and aborts cleanly (no changes written) if
the expected block isn't found exactly once -- e.g. if the file has already
been patched, or doesn't match the expected version.
"""
import shutil
import sys

OLD_BLOCK = '''        self.setTimeout(None)
        transport.SSHServerTransport.connectionLost(self, reason)
        self.transport.connectionLost(reason)
        self.transport = None'''

NEW_BLOCK = '''        self.setTimeout(None)
        transport.SSHServerTransport.connectionLost(self, reason)
        try:
            self.transport.connectionLost(reason)
        except Exception:
            # When running behind a PROXY-protocol wrapper (cowrie.cfg
            # listen_endpoints = haproxy:...), self.transport here is the
            # HAProxyProtocolWrapper, whose own connectionLost() is what
            # called into this method in the first place -- calling it
            # again re-enters its teardown (self.factory.unregisterProtocol)
            # a second time, which raised KeyError on every single
            # disconnect ("del self.protocols[p]" on an already-removed
            # entry). This re-notification isn't needed for our own
            # cleanup below, so any exception from it is safe to swallow.
            pass
        self.transport = None'''


def main():
    if len(sys.argv) != 2:
        print("Usage: python3 patch_transport_connectionlost.py <path to transport.py>")
        sys.exit(1)
    path = sys.argv[1]

    with open(path, encoding="utf-8") as f:
        original = f.read()

    count = original.count(OLD_BLOCK)
    if count != 1:
        print(f"ABORT: expected exactly 1 occurrence of the connectionLost block, found {count}.")
        print("No changes written. Paste the file contents back for a manual diff.")
        sys.exit(1)

    patched = original.replace(OLD_BLOCK, NEW_BLOCK)

    backup_path = path + ".bak2"
    shutil.copyfile(path, backup_path)
    with open(path, "w", encoding="utf-8") as f:
        f.write(patched)

    print(f"Patched successfully. Backup saved to {backup_path}")


if __name__ == "__main__":
    main()
