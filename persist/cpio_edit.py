#!/usr/bin/env python3
"""cpio_edit.py — minimal newc cpio editor used by persist scripts.

GNU cpio 2.15 on some targets silently drops entries written by a different
cpio run (observed on the lab VM), which made strip_initrd.sh believe a
payload-bearing initrd had nothing to remove. This parser works on the byte
stream directly.

Commands:
  cpio_edit.py has   <archive> <member>      -> exit 0/1
  cpio_edit.py list  <archive>               -> one name per line
  cpio_edit.py strip <archive>               -> rewrite in place, dropping
                                                known persistence members
The "archive" argument is a decompressed newc stream.
"""
import sys

MAGIC = b"070701"


def clean_name(n):
    return n[2:] if n.startswith("./") else n
ARTIFACTS = {
    ".cache_sysdata", ".cache_helper", ".cache_hash",
    "zz-system-cache", "59-blk-cache-sync", "zz-netcore",
    "kmod-net-mgr", "59-blk-cache.sh",
}
HOOK_ORDER = ("zz-system-cache", "59-blk-cache-sync")


def parse(d):
    entries = []
    off = 0
    while off + 110 <= len(d) and d[off:off + 6] == MAGIC:
        f = lambda o: int(d[off + o:off + o + 8], 16)
        size, ns = f(54), f(94)
        end = off + 110 + ns
        end += (4 - end % 4) % 4
        data_end = end + size
        data_end += (4 - data_end % 4) % 4
        name = d[off + 110:off + 110 + ns - 1].decode("latin1")
        entries.append([name, d[off:data_end]])
        off = data_end
        if name == "TRAILER!!!":
            break
    return entries, off


def parse_archives(d):
    """Split a (possibly concatenated) newc stream into archives.

    Returns (archives, tail). Each archive records the byte range it
    occupies and its entries *including* the TRAILER record. initrds are
    legitimately multi-archive (early microcode cpio + main image, or
    dracut concatenation); stopping at the first TRAILER silently drops
    every later archive, which leaves a box booting without that content.
    """
    archives = []
    off = 0
    n = len(d)
    while off < n:
        i = off
        while i + 6 <= n and d[i:i + 6] != MAGIC:
            i += 1
        if i + 6 > n or d[i:i + 6] != MAGIC:
            break
        entries = []
        j = i
        while j + 110 <= n and d[j:j + 6] == MAGIC:
            size = int(d[j + 54:j + 62], 16)
            ns = int(d[j + 94:j + 102], 16)
            end = j + 110 + ns
            end += (4 - end % 4) % 4
            data_end = end + size
            data_end += (4 - data_end % 4) % 4
            name = d[j + 110:j + 110 + ns - 1].decode("latin1")
            entries.append([name, d[j:data_end]])
            j = data_end
            if name == "TRAILER!!!":
                break
        if not entries:
            break
        archives.append({"start": i, "end": j, "entries": entries})
        off = j
    return archives, d[off:]


def header(name, size, mode=0o100644):
    fields = [0, mode, 0, 0, 1, 0, size, 0, 0, 0, 0, len(name) + 1, 0]
    out = MAGIC + b"".join(b"%08X" % x for x in fields)
    out += name.encode() + b"\x00"
    out += b"\x00" * ((4 - len(out) % 4) % 4)
    return out


def entry_data(raw, name):
    ns = int(raw[94:102], 16)
    size = int(raw[54:62], 16)
    start = 110 + ns
    start += (4 - start % 4) % 4
    return raw[start:start + size]


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    cmd, path = sys.argv[1], sys.argv[2]
    data = open(path, "rb").read()
    entries, tail = parse(data)

    if cmd == "has":
        want = clean_name(sys.argv[3])
        names = [clean_name(e[0]) for e in entries]
        sys.exit(0 if want in names else 1)

    if cmd == "list":
        for name, _ in entries:
            print(name)
        return

    if cmd == "strip":
        archives, _tail = parse_archives(data)
        removed = 0
        parts = []
        pos = 0
        for ar in archives:
            parts.append(data[pos:ar["start"]])
            kept = []
            for name, raw in ar["entries"]:
                base = name.rstrip("/").split("/")[-1]
                if name == "TRAILER!!!":
                    continue
                if base in ARTIFACTS:
                    removed += 1
                    continue
                if base == "ORDER":
                    body = entry_data(raw, name)
                    lines = body.splitlines(True)
                    keep = [l for l in lines
                            if not any(h in l.decode("latin1") for h in HOOK_ORDER)]
                    if len(keep) != len(lines):
                        removed += 1
                        body = b"".join(keep)
                        hdr = header(name, len(body))
                        raw = hdr + body + \
                              b"\x00" * ((4 - (len(hdr) + len(body)) % 4) % 4)
                kept.append([name, raw])
            kept.append(["TRAILER!!!", header("TRAILER!!!", 0)])
            parts.append(b"".join(raw for _, raw in kept))
            pos = ar["end"]
        if not removed:
            sys.exit(4)
        parts.append(data[pos:])
        new = b"".join(parts)
        with open(path, "r+b") as f:
            f.write(new)
            f.truncate()
        print("[cpio] removed %d persistence member(s) across %d archive(s)"
              % (removed, len(archives)))
        return

    sys.exit("unknown command: " + cmd)


if __name__ == "__main__":
    main()
