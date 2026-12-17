#!/usr/bin/env python3
"""
unlock.py — Generate/verify the escape hatch token for uninstall.sh

The escape hatch uses a path and content derived from TRIGGER_SECRET:
  Path:    /var/lib/.<sha256(secret + "ul")[:8]>  (8 hex chars)
  Content: 8 bytes = XOR(secret[0:8], current_hour_bytes)

Blue team cannot forge the token without knowing TRIGGER_SECRET.
Token is valid for ±1 hour (clock drift tolerance).

Usage:
  python3 scripts/unlock.py               # print path + token (dry run)
  python3 scripts/unlock.py --write       # write token to path (needs root)
  python3 scripts/unlock.py --verify      # check if valid token exists
  python3 scripts/unlock.py --remove      # remove unlock file (re-lock)
  python3 scripts/unlock.py --info        # show derived path without secret

Environment:
  TRIGGER_SECRET   (required) 32-char secret from config.mk
"""
import hashlib
import os
import struct
import sys
import time

USAGE = __doc__


def get_secret() -> bytes:
    s = os.environ.get("TRIGGER_SECRET", "")
    if not s:
        sys.exit("[x] TRIGGER_SECRET not set.\n"
                 "    export TRIGGER_SECRET='<your 32-char secret>'")
    b = s.encode()[:32]
    if len(b) < 8:
        sys.exit("[x] TRIGGER_SECRET too short (need >= 8 bytes)")
    return b


def unlock_path(secret: bytes) -> str:
    h = hashlib.sha256(secret + b"ul").hexdigest()[:8]
    return "/var/lib/.%s" % (h)


def make_token(secret: bytes, hour: int) -> bytes:
    """8 bytes = XOR(secret[:8], little-endian uint64(hour))"""
    h = struct.pack("<Q", hour)
    return bytes(secret[i] ^ h[i] for i in range(8))


def current_hour() -> int:
    return int(time.time()) // 3600


def write_token(path: str, secret: bytes):
    hour = current_hour()
    token = make_token(secret, hour)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(token)
    os.chmod(path, 0o600)
    print("[+] Unlock token written: %s" % (path))
    print("    Hour slot: %s  (valid +/-1h)" % (hour))
    print("    Token:     %s" % (token.hex()))


def verify_token(path: str, secret: bytes) -> bool:
    try:
        with open(path, "rb") as f:
            tok = f.read(8)
    except FileNotFoundError:
        return False
    hour = current_hour()
    for h in (hour - 1, hour, hour + 1):
        if tok == make_token(secret, h):
            return True
    return False


def main():
    args = sys.argv[1:]

    if "--help" in args or "-h" in args:
        print(USAGE)
        return

    if "--info" in args:
        # Show path without revealing secret
        secret = get_secret()
        print("Unlock path: %s" % (unlock_path(secret)))
        return

    secret = get_secret()
    path = unlock_path(secret)

    if "--remove" in args:
        try:
            os.unlink(path)
            print("[+] Unlock removed: %s" % (path))
        except FileNotFoundError:
            print("[i] Not present: %s" % (path))
        return

    if "--verify" in args:
        if verify_token(path, secret):
            print("[+] Valid unlock token at %s" % (path))
            sys.exit(0)
        else:
            print("[-] No valid token at %s" % (path))
            sys.exit(1)

    if "--write" in args:
        try:
            write_token(path, secret)
        except OSError:
            # While the module is armed, an existing token is hidden from
            # stat and its open(O_CREAT|O_TRUNC) is denied. Remove the stale
            # entry (unlink of the token path is not protected) and retry.
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
            write_token(path, secret)
        return

    # Default: dry run — print what would be written
    hour = current_hour()
    token = make_token(secret, hour)
    print("Path:    %s" % (path))
    print("Content: %s  (8 bytes, hour=%s)" % (token.hex(), hour))
    print("Valid:   hour %s..%s  (~%ss remaining)" % (hour-1, hour+1, (hour+2)*3600 - int(time.time())))
    print()
    print("To arm:  sudo python3 scripts/unlock.py --write")
    print("To use:  sudo bash persist/uninstall.sh  (auto-arms, then removes token)")


if __name__ == "__main__":
    main()
