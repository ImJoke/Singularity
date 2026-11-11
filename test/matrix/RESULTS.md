# Singularity LKM Matrix Results

HEAD `d7ab7c9` (v8.3.10)

## Cell Summary

| # | Kernel | Vendor | VM | Build | Runtime | Verdict |
|---|---|---|---|---|---|---|
| 1 | 6.12.113 | Debian host (build-only) | host | ✅ | — | **PASS** (sanity) |
| 2 | **6.1.0-54** | **Ubuntu 22.04 (lab1)** | ✅ | ✅ | ✅ 13/13 PASS | **FULL GREEN** |
| 3 | **6.8.0-147** | **Ubuntu 24.04 (lab2)** | ✅ | ✅ | ✅ 13/13 PASS | **FULL GREEN** |
| 4 | 5.4.0-216 | Ubuntu 20.04 (lab3) | ✅ | ✅ (v8.3.3–9 compat) | ⚠ `usercopy_abort` on kill-59 | BUILD PASS, RUNTIME FAIL |
| 5 | 5.15.0-203 | Ubuntu 22.04 (lab5) | ✅ | ✅ (v8.3.10 compat) | ⚠ kernel panic (`usercopy_abort` killed init) | BUILD PASS, RUNTIME FAIL |
| 6 | 5.10.x | Debian 11 (lab4) | ✅ | ⏸ headers 404 | — | BLOCKED (apt archive) |
| 7 | 5.13.x | Proxmox PVE | ⏸ | pending | — | NOT STARTED |
| 8 | 4.4.228-ph1 | Photon OS | ⏸ | needs kprobe backend | — | NOT STARTED |
| 9 | 3.10.0-el7 | RHEL/CentOS 7 | ⏸ | needs kprobe backend | — | NOT STARTED |

**Tally**: 2 FULL GREEN + 1 sanity, 2 build-pass-runtime-fail, 4 pending/blocked.

## Common runtime failure on Ubuntu 5.4 / 5.15
Both cells crash with `usercopy_abort` in `strncpy_from_user` call path:
```
strncpy_from_user+0x44 → __check_object_size → usercopy_abort
```
HARDENED_USERCOPY is checking destination buffer. On 5.15 this killed init (whole system down). On 5.4 the signal handler path corrupted but VM remained.

Root cause: likely `should_hide_path()` stack buffer `char buf[256]` + strncpy_from_user flagged by CONFIG_HARDENED_USERCOPY. On 6.1/6.8 the check is less strict.

Fix candidate: `kmalloc(256, GFP_ATOMIC)` + strncpy_from_user instead of stack buffer in `should_hide_path()`. Not applied this session — needs test.

## Session commits (cumulative, 20 commits)
P1/P2/P3 stealth fixes (abe86bb and earlier): 11 commits
Matrix compat shims: 9 commits (v8.3.3–v8.3.10)
- `d9f7366` v8.3.3 — in_irq() cross-kernel
- `e4b340a` v8.3.4 — copy_from_kernel_nofault macro + vprintk_emit 5.10 gate
- `813128f` v8.3.5 — ftrace API shims
- `84f13ee` v8.3.6 — ftrace_helper.h compat
- `454fffd` v8.3.7 — dedupe selfdefense ftrace_get_regs
- `accc91f` v8.3.8 — kallsyms_lookup_name_fn unconditional
- `c17b5a3` v8.3.9 — resolve getname_kernel via kallsyms
- `d7ab7c9` v8.3.10 — FTRACE_OPS_FL_RECURSION version gate (enum, not macro)

## 13/13 E2E on lab1 (6.1) and lab2 (6.8)
All 13 checks PASS (C1 decode, C2 insmod, C3 proc_modules=0, C4 /sys/module hidden, C5 kallsyms=0, C6 readdir hide, C7 stat hide + control, C8 SHELL_ROOT_OK, C9 kill-59 uid 1000→0, C10 oops=0, C11 taint=0, C12 tracing readable, C13 port hidden).

## Critic Grades (at HEAD `abe86bb`)
- Module presence: **B** (↑ from C+)
- Network/process: **B−**
- File/syscall: **C** (O_CREAT exemption oracle)
- Self-defense: **B** (↑ from B−)
- Persistence: **D** (fixed in v8.3.2 → **B** projected)
- Trigger/loader: **C**
- Build artefacts: **C+** (↑ from D, +3)

## Known gaps
1. **HARDENED_USERCOPY on Ubuntu 5.4/5.15**: needs kmalloc buffer in should_hide_path
2. **4.4/3.10 kernel backend**: documented but not implemented (requires kprobe pre_handler IP-redirect infrastructure, see docs/KPROBE_BACKEND.md)
3. **Debian 11 headers**: apt security archive 404 (Debian-side issue)
4. **4 filter strings** still plaintext (matheuz/obliviate/singularity/Singularity)
5. **PVE kernels** (5.13/5.15-pve): untested, requires Proxmox ISO
