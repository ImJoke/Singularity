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
    # mount namespace / device path surface (root adversary)
    "mount", "umount", "oldumount", "pivot_root", "swapon", "quotactl",
    "open_tree", "fspick", "mount_setattr", "move_mount",
    # ia32-only dispatch entries (no x64 twin, so the dispatch dimension
    # cannot see them): the 32-bit old-stat and truncate ABI.
    "ia32_truncate64", "ia32_ftruncate64", "fstat64",
]

# Hooks that intentionally do not deny hidden paths, with the reason the
# decision is safe (documented here so a critic sees the judgement).
EXEMPT = {
    "fstat": "fd-based: no path; camo handled by the fstat hook",
    "statfs64": "x64 userspace uses statfs; ia32 statfs64 covered by the compat hook",
    "ftruncate": "fd-based: open(hidden) is denied, so no hidden fd exists",
    "ia32_ftruncate64": "fd-based: open(hidden) is denied, so no hidden fd exists",
    "fstat64": "fd-based: same as fstat (no path); camo handled by the fstat hook",}

# 32-bit entries the kernel maps onto a differently named compat handler:
# the i386 fstatat64 slot dispatches to compat_sys_newfstatat on kernels
# before the __ia32_* rename (arch/x86/entry/syscall_32.c). Hooking the
# named alias covers the slot, so accept it when checking the entry.
ALIASES = {"fstatat64": ("newfstatat",)}

RE_HOOK = re.compile(r'HOOK\(\s*"([^"]+)"')


# Two generated-table shapes in the wild:
#   Debian/Ubuntu >=5.10: __SYSCALL(nr, sys_open) / __SYSCALL_WITH_COMPAT(nr, sys_x, compat_sys_x)
#   Ubuntu 5.4 / 4.4      : __SYSCALL_64(nr, __x64_sys_open, ) / __SYSCALL_32(nr, __ia32_sys_open, )
# __SYSCALL_I386 in the 5.4 32-bit table (each entry emitted twice: the
# native sys_* name and the __ia32_sys_* alias), plus __SYSCALL_NORETURN.
# Parse all of them, and derive
# the canonical entry symbol from whichever form the header used.
RE_TABLE = re.compile(
    r"\s*__SYSCALL(?:_64|_32|_I386|_WITH_COMPAT|_NORETURN)?\("
    r"\s*(\d+)\s*,\s*([A-Za-z0-9_]+)\s*(?:,\s*([A-Za-z0-9_]*)\s*)?\)")

_PREFIXES = ("__x64_sys_", "__ia32_sys_", "__ia32_compat_sys_",
             "sys_", "compat_sys_")


def _base_of(sym):
    for p in _PREFIXES:
        if sym.startswith(p):
            b = sym[len(p):]
            # compat wrappers keep the arch tag inside the name
            # (__ia32_compat_sys_x86_stat64, compat_sys_ia32_stat64):
            # the syscall base is what follows it.
            if p in ("__ia32_compat_sys_", "compat_sys_") and \
                    b.startswith(("x86_", "ia32_")):
                b = b.split("_", 1)[1]
            return b
    return sym


def kernel_version(root):
    """Major.minor from the header tree's kernel.release, else None."""
    for rel in ("include/config/kernel.release", "include/generated/utsrelease.h"):
        f = Path(root) / rel
        if not f.exists():
            continue
        txt = f.read_text(errors="replace")
        m = re.search(r"(\d+)\.(\d+)", txt)
        if m:
            return (int(m.group(1)), int(m.group(2)))
    return None


def parse_table(path, arch, kver=None):
    """Map (nr, base) -> set of entry symbols for one generated table."""
    rows = []
    for line in Path(path).read_text().splitlines():
        m = RE_TABLE.match(line)
        if m:
            nr, sym, compat = m.groups()
            rows.append((int(nr), sym, compat))
    # Before 4.17 the ia32 table calls the plain sys_* wrappers (the 32-bit
    # emulation reused them); the __ia32_* namespace arrives with the 4.17
    # syscall rework. The table text alone cannot tell 4.4 from 6.x (both
    # write sys_*), so key it off the header tree's kernel version.
    ia32_namespace = arch == "ia32" and not (kver and kver < (4, 17))
    entries = {}
    for nr, sym, compat in rows:
        if arch == "ia32" and not ia32_namespace:
            entry = sym
        elif sym.startswith(("__x64_sys_", "__ia32_sys_",
                             "__ia32_compat_sys_")):
            entry = sym
        elif arch == "x64":
            entry = "__x64_sys_%s" % _base_of(sym)
        elif compat:
            ctail = compat[len("compat_sys_"):] if compat.startswith("compat_sys_") else compat
            entry = "__ia32_compat_sys_%s" % ctail
        elif sym.startswith("compat_sys_"):
            entry = "__ia32_compat_sys_%s" % sym[len("compat_sys_"):]
        else:
            entry = "__ia32_sys_%s" % _base_of(sym)
        entries.setdefault((nr, _base_of(sym)), set()).add(entry)
    return entries


def table_paths(root):
    root = Path(root)
    gen = root / "arch/x86/include/generated/asm"
    return {
        "x64": gen / "syscalls_64.h",
        "ia32": gen / "syscalls_32.h",
    }


def ia32_hooked_names(hooked):
    """Bases of hooked __ia32_* symbols (alias fallback above)."""
    return {_base_of(h) for h in hooked if h.startswith("__ia32_")}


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
    kver = kernel_version(hdr)
    tables = {k: parse_table(p, k, kver) for k, p in tp.items()}
    hooked = hooked_symbols(a.src)
    ia32_hooked_bases = ia32_hooked_names(hooked)

    gaps = []
    absent = []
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
            for at in ALIASES.get(sym, ()):
                for (anr, ab), aentries in tables["ia32"].items():
                    if ab == at:
                        entries = entries | aentries
            # the generated table may not list the alias handler at all
            # (5.4's i386 table has no newfstatat line although the kernel
            # dispatches fstatat64 to compat_sys_newfstatat): accept a
            # hook whose own base name is the alias.
            alias_covered = bool(set(ALIASES.get(sym, ())) & ia32_hooked_bases)
            if not (entries & hooked) and not alias_covered:
                gaps.append({"arch": "ia32", "nr": nr, "sym": sym,
                             "want": sorted(entries)})
        # A syscall the kernel does not define (openat2 on 5.4, mount_setattr
        # before 5.12, the 16-bit chown ABI on x86) has no surface to hook:
        # report it as absent, not as a gap. A parse failure is caught below
        # by the match-ratio guard.
        if not matched and name not in EXEMPT:
            absent.append(name)
    if len(absent) > len(PATH_SYSCALLS) // 2:
        sys.exit("syscall_surface: %d/%d path syscalls missing from the "
                 "tables — header format not understood; refusing to report "
                 "a clean surface" % (len(absent), len(PATH_SYSCALLS)))

    # Second dimension: every x64 syscall the module hooks must have its
    # ia32 dispatch entry hooked too. The 32-bit table often dispatches a
    # compat/time32 handler that the native wrapper next to it does not see.
    # Pre-4.17 kernels have no __ia32_* wrappers at all (the 32-bit table
    # calls sys_* directly), so the dimension only applies once they exist.
    pre_ia32 = not any(e.startswith("__ia32_")
                       for es in tables["ia32"].values() for e in es)
    for sym in (() if pre_ia32 else sorted(hooked)):
        if not sym.startswith("__x64_sys_"):
            continue
        base = sym[len("__x64_sys_"):]
        for (nr, b), entries in tables["ia32"].items():
            cand = {base, "ia32_" + base, base + "_time32",
                    base + "_time64", base + "64", "ia32_" + base + "64"}
            if b not in cand:
                continue
            if not (entries & hooked):
                gaps.append({"arch": "ia32-dispatch", "nr": nr, "sym": b,
                             "want": sorted(entries)})

    covered = [g for g in gaps if g["sym"] not in EXEMPT]
    if a.json:
        print(json.dumps({"gaps": gaps, "absent": absent,
                          "uncovered": len(covered)}, indent=2))
    else:
        for g in gaps:
            tag = "EXEMPT" if g["sym"] in EXEMPT else "GAP"
            print("%-6s %-4s %-22s want %s%s" % (
                tag, g["arch"], g["sym"], ", ".join(g["want"]),
                "  (%s)" % EXEMPT[g["sym"]] if g["sym"] in EXEMPT else ""))
        if absent:
            print("SKIP   absent on this kernel: %s" % ", ".join(absent))
        print("syscall_surface: %d gap(s)" % len(covered))
    return 1 if covered else 0


if __name__ == "__main__":
    sys.exit(main())
