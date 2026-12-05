#!/usr/bin/env python3
"""scrub_paths.py <module.ko> <build_root>

Remove build provenance from a module: the absolute build-tree path that
the kernel WARN/might_sleep machinery embeds, the project's own relative
source paths (modules/*.c, ftrace/*.c, trigger_secret.h) and the compiler
identification string. Every substitution is length-preserving, so no ELF
offset moves.
"""
import re
import sys

# (needle, preferred replacement). Order matters: longer needles first.
RULES = (
    (b"modules/../include/", b"drivers/platform/"),
    (b"modules/", b"drivers/"),
    (b"ftrace/", b"kernel/"),
    (b"trigger_secret", b"platform_data_"),
)

IDENT = re.compile(rb"(?:GCC|clang)[: ][^\x00]{0,60}")


def pad(src, base):
    """Return base grown/shrunk to exactly len(src) bytes."""
    if len(base) >= len(src):
        return base[:len(src)]
    return base + b"x" * (len(src) - len(base))


def main():
    if len(sys.argv) != 3:
        sys.exit("usage: scrub_paths.py <module.ko> <build_root>")
    path, root = sys.argv[1], sys.argv[2]
    data = open(path, "rb").read()
    total = 0

    root_b = root.rstrip("/").encode() + b"/"
    repl = pad(root_b, b"kernel/")
    n = data.count(root_b)
    if n:
        data = data.replace(root_b, repl)
        total += n

    for needle, base in RULES:
        n = data.count(needle)
        if n:
            data = data.replace(needle, pad(needle, base))
            total += n

    data, n = IDENT.subn(lambda m: pad(m.group(0), b"built by cc"), data)
    total += n

    if total:
        open(path, "wb").write(data)
    print("[scrub] %s: %d occurrence(s)" % (path, total))


if __name__ == "__main__":
    main()
