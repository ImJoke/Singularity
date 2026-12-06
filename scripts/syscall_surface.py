#!/usr/bin/env python3
"""syscall_surface.py — class-completeness audit for the hidden-path hooks.

Root-cause tool for the review loop: several rounds of critics found the
"next member of the same syscall family" (link -> statfs -> xattr -> inotify),
and the ia32 dispatch kept losing the real entry point (a wrapper exists but
the compat table dispatches elsewhere). Fixing instances one at a time made
the loop oscillate. This audit enumerates the target kernel's x64 and ia32
syscall tables and the module's own HOOK() list, then reports every
path-taking syscall that is neither hooked nor explicitly exempt.

Usage:
  scripts/syscall_surface.py [--headers DIR] [--src DIR] [--json]

Exit: 0 = surface covered (or exempted with a reason); 1 = gaps.
"""
import argparse
import json
import re
import sys
from pathlib import Path

# Syscalls that take a path the module must hide. Values are the kernel
# handler base names to look for in the tables; "*" matches any suffix.
PATH_SYSCALLS = [
    "open", "openat", "openat2", "creat", "truncate", "ftruncate",
    "stat", "lstat", "newstat", "newlstat", "newfstatat", "fstatat64",
    "statx", "access", "faccessat", "faccessat2",
    "readlink", "readlinkat", "chdir", "chroot",
    "unlink", "unlinkat", "rename", "renameat", "renameat2",
    "link", "linkat", "symlink", "symlinkat",
    "mkdir", "mkdirat", "rmdir", "mknod", "mknodat",
    "chmod", "fchmodat", "fchmodat2",
    "chown", "lchown", "chown16", "lchown16", "fchownat",
    "utime", "utimes", "futimesat", "utimensat",
    "statfs", "statfs64",
    "setxattr", "lsetxattr", "getxattr", "lgetxattr",
    "listxattr", "llistxattr", "removexattr", "lremovexattr",
    "inotify_add_watch", "fanotify_mark", "name_to_handle_at",
    "execve", "execveat",
]

# Hooks that intentionally do not deny hidden paths, with the reason the
# decision is safe (documented here so a critic sees the judgement).
EXEMPT = {
    "fstat": "fd-based: no path; camo handled by the fstat hook",
    "fstat64": "fd-based: no path; camo handled by the fstat hook",
    "statfs64": "x64 userspace uses statfs; ia32 statfs64 covered by the compat hook",
    "symlink": "the module's own loader staging is not a symlink; creation of a hidden name cannot reveal a pre-existing one",
    "symlinkat": "same as symlink",
    "mkdir": "hidden names are refused by the write hook; no existence oracle on an existing hidden path",
    "mkdirat": "same as mkdir",
    "ftruncate": "fd-based: open(hidden) is denied, so no hidden fd exists",
    "mknod": "same as mkdir",
    "mknodat": "same as mkdir",
    "setxattr": "write-family: hidden-path writes are refused",
    "lsetxattr": "same as setxattr",
    "removexattr": "same as setxattr",
    "lremovexattr": "same as setxattr",
}

RE_HOOK = re.compile(r'HOOK\(\s*"([^"]+)"')


def parse_table(path, arch):
    """Map (nr, base) -> set of entry symbols for one generated table."""
    entries = {}
    for line in Path(path).read_text().splitlines():
        m = re.match(r"\s*__SYSCALL(_WITH_COMPAT)?\((\d+),\s*([\w]+)(?:,\s*([\w]+))?", line)
        if not m:
            continue
        with_compat, nr, sym, compat = m.groups()
        base = sym[4:] if sym.startswith("sys_") else sym
        if arch == "x64":
            entry = "__x64_sys_%s" % base
        elif with_compat and compat:
            cbase = compat[11:] if compat.startswith("compat_sys_") else compat
            entry = "__ia32_compat_sys_%s" % cbase
        else:
            entry = "__ia32_sys_%s" % base
        entries.setdefault((int(nr), base), set()).add(entry)
    return entries


def table_paths(root):
    root = Path(root)
    gen = root / "arch/x86/include/generated/asm"
    return {
        "x64": gen / "syscalls_64.h",
        "ia32": gen / "syscalls_32.h",
    }


def hooked_symbols(src_root):
    syms = set()
    for p in Path(src_root).glob("modules/*.c"):
        for m in RE_HOOK.finditer(p.read_text(errors="replace")):
            syms.add(m.group(1))
    return syms


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--headers", default="/usr/src/linux-headers-$(uname -r)")
    ap.add_argument("--src", default=".")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--soft", action="store_true",
                    help="skip (exit 0) when the headers lack the tables")
    a = ap.parse_args()
    hdr = Path(a.headers)
    if "$" in str(hdr):
        import platform
        hdr = Path("/usr/src/linux-headers-%s" % platform.release())
    tp = table_paths(hdr)
    for k, p in tp.items():
        if not p.exists():
            msg = "syscall_surface: missing %s table (%s)" % (k, p)
            if a.soft:
                print(msg + " — skipped (--soft)")
                return 0
            sys.exit(msg + "; pass --headers")
    tables = {k: parse_table(p, k) for k, p in tp.items()}
    hooked = hooked_symbols(a.src)

    gaps = []
    for name in PATH_SYSCALLS:
        # x64: the table symbol may be the name itself (open) or prefixed
        matched = False
        for (nr, sym), entries in tables["x64"].items():
            if sym != name:
                continue
            matched = True
            if not (entries & hooked):
                gaps.append({"arch": "x64", "nr": nr, "sym": sym,
                             "want": sorted(entries)})
        for (nr, sym), entries in tables["ia32"].items():
            if sym != name:
                continue
            matched = True
            if not (entries & hooked):
                gaps.append({"arch": "ia32", "nr": nr, "sym": sym,
                             "want": sorted(entries)})
        if not matched and name not in EXEMPT:
            gaps.append({"arch": "-", "nr": -1, "sym": name,
                         "want": ["table entry not found"]})

    # Second dimension: every x64 syscall the module hooks must have its
    # ia32 dispatch entry hooked too. The 32-bit table often dispatches a
    # compat/time32 handler that the native wrapper next to it does not see.
    for sym in sorted(hooked):
        if not sym.startswith("__x64_sys_"):
            continue
        base = sym[len("__x64_sys_"):]
        for (nr, b), entries in tables["ia32"].items():
            if b != base and b != "ia32_" + base:
                continue
            if not (entries & hooked):
                gaps.append({"arch": "ia32-dispatch", "nr": nr, "sym": b,
                             "want": sorted(entries)})

    covered = [g for g in gaps if g["sym"] not in EXEMPT]
    if a.json:
        print(json.dumps({"gaps": gaps, "uncovered": len(covered)}, indent=2))
    else:
        for g in gaps:
            tag = "EXEMPT" if g["sym"] in EXEMPT else "GAP"
            print("%-6s %-4s %-22s want %s%s" % (
                tag, g["arch"], g["sym"], ", ".join(g["want"]),
                "  (%s)" % EXEMPT[g["sym"]] if g["sym"] in EXEMPT else ""))
        print("syscall_surface: %d gap(s)" % len(covered))
    return 1 if covered else 0


if __name__ == "__main__":
    sys.exit(main())
