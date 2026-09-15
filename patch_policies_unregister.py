#!/usr/bin/env python3
"""
patch_policies_unregister.py

One-shot patch for Twisted's twisted/protocols/policies.py: makes
WrappingFactory.unregisterProtocol() idempotent.

Why: cowrie's PROXY-protocol setup (HAProxyProtocolWrapper) ends up calling
connectionLost() on a closed connection's wrapper twice under some teardown
paths. The first call's unregisterProtocol() removes the protocol from
self.protocols with `del self.protocols[p]`; the second call then raises
KeyError, which Twisted logs as an "Unhandled Error" with a ~40-line
traceback -- once per connection close. On a busy honeypot (thousands of
bot connections a day, each auth-and-disconnect), this bloats cowrie.log
with pure noise and burns disk space for no benefit.

Fix: change `del self.protocols[p]` to `self.protocols.pop(p, None)`, which
does the same cleanup but doesn't raise if the entry is already gone. This
doesn't change any honeypot-facing behavior -- it's purely making a
teardown path safe to run twice.

Run on the Pi:
    python3 patch_policies_unregister.py ~/cowrie/cowrie-env/lib/python3.13/site-packages/twisted/protocols/policies.py

Makes a .bak copy before writing, and aborts cleanly (no changes written) if
the expected block isn't found exactly once -- e.g. if the file has already
been patched, or doesn't match the expected version.
"""
import shutil
import sys

OLD_BLOCK = '''    def unregisterProtocol(self, p):
        """
        Called by protocols when they go away.
        """
        del self.protocols[p]'''

NEW_BLOCK = '''    def unregisterProtocol(self, p):
        """
        Called by protocols when they go away.
        """
        self.protocols.pop(p, None)'''


def main():
    if len(sys.argv) != 2:
        print("Usage: python3 patch_policies_unregister.py <path to twisted/protocols/policies.py>")
        sys.exit(1)
    path = sys.argv[1]

    with open(path, encoding="utf-8") as f:
        original = f.read()

    count = original.count(OLD_BLOCK)
    if count != 1:
        print(f"ABORT: expected exactly 1 occurrence of the unregisterProtocol block, found {count}.")
        print("No changes written. Paste the file contents back for a manual diff.")
        sys.exit(1)

    patched = original.replace(OLD_BLOCK, NEW_BLOCK)

    backup_path = path + ".bak"
    shutil.copyfile(path, backup_path)
    with open(path, "w", encoding="utf-8") as f:
        f.write(patched)

    print(f"Patched successfully. Backup saved to {backup_path}")


if __name__ == "__main__":
    main()
