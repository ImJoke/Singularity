#!/usr/bin/env python3
"""Emit the provenance header for a committed evidence log.

Everything is computed host-side with hashlib (never through the guest's
sha256sum, which the armed module camouflages): full 64-hex digests of the
tested artifacts, the battery script, the git commit and the time.

Usage:
  scripts/evidence_header.py --what "battery 39/39, 6.8 cell" \
      --file net_core_helper.ko dist/blob.bin dist/stager /tmp/vNN.inj \
      > test/matrix/6.8/<log>.header

The log is then `cat <log>.header <battery-output>`; keep the body verbatim.
"""
import argparse
import datetime
import hashlib
import subprocess
import sys


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:          # a missing input must fail loudly
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--what", required=True)
    ap.add_argument("--file", nargs="*", default=[])
    ap.add_argument("--repo", default=".")
    ap.add_argument("--commit", help="override the detected HEAD (12-hex)")
    ap.add_argument("--tag", default="", help="tag label printed with --commit")
    ap.add_argument("--note", action="append", default=[],
                    help="extra '# ' provenance line (repeatable)")
    ap.add_argument("--body", help="log body file; its digest is recorded")
    a = ap.parse_args()

    if a.commit:
        try:
            full = subprocess.run(
                ["git", "-C", a.repo, "rev-parse", "--verify", a.commit + "^{commit}"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, check=True).stdout.strip()
        except subprocess.CalledProcessError:
            sys.exit("evidence_header: --commit %r is not a commit in %s"
                     % (a.commit, a.repo))
        head, tag = full[:12], a.tag
    else:
        try:
            head = subprocess.run(
                ["git", "-C", a.repo, "rev-parse", "--short=12", "HEAD"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, check=True).stdout.strip()
            tag = subprocess.run(
                ["git", "-C", a.repo, "describe", "--tags", "--exact-match", "HEAD"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True).stdout.strip()
        except subprocess.CalledProcessError:
            head, tag = "unknown", ""

    print("# evidence: %s" % a.what)
    print("# commit %s%s" % (head, (" (tag %s)" % tag) if tag else ""))
    print("# generated %s" % datetime.datetime.now(datetime.timezone.utc)
          .strftime("%Y-%m-%dT%H:%M:%SZ"))
    for path in a.file:
        print("# sha256 %s  %s" % (sha256(path), path))
    print("# digests computed host-side with hashlib; in-guest sha256sum of the")
    print("# live initrd is camouflaged by design (C15/C20), so never trust it.")
    if a.body:
        print("# body sha256 %s  %s" % (sha256(a.body), a.body))
    for n in a.note:
        print("# %s" % n)
    return 0


if __name__ == "__main__":
    sys.exit(main())
