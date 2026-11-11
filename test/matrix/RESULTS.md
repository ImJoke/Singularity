# Singularity LKM Matrix Results

HEAD `b381231` (v8.3.16)

## Cell Summary — FINAL for this session

| # | Kernel | Vendor | VM | Build | Runtime | Verdict |
|---|---|---|---|---|---|---|
| 1 | 6.12.113 | Debian host (build-only) | host | ✅ | — | **PASS** (sanity) |
| 2 | **6.1.0-54** | **Ubuntu 22.04 (lab1)** | ✅ | ✅ | ✅ 13/13 PASS | **FULL GREEN** |
| 3 | **6.8.0-147** | **Ubuntu 24.04 (lab2)** | ✅ | ✅ | ✅ 13/13 PASS | **FULL GREEN** |
| 4 | **5.15.0-203** | **Ubuntu 22.04 (lab5)** | ✅ | ✅ | ✅ 13/13 PASS | **FULL GREEN** |
| 5 | 5.4.0-216 | Ubuntu 20.04 (lab3) | ✅ | ✅ (7 compat commits) | ⚠ stack exhaustion → panic | **BUILD PASS, RUNTIME FAIL** |
| 6 | 5.10.x | Debian 11 (lab4) | ✅ | ⏸ headers 404 | — | BLOCKED |
| 7 | 5.13.x | Proxmox PVE | ⏸ | pending | — | NOT STARTED |
| 8 | 4.4.228-ph1 | Photon OS | ⏸ | needs kprobe backend | — | NOT STARTED |
| 9 | 3.10.0-el7 | RHEL/CentOS 7 | ⏸ | needs kprobe backend | — | NOT STARTED |

**Session tally**: **3 FULL GREEN + 1 sanity**, 1 build-pass-runtime-fail, 4 pending/blocked.

## 5.4 cell failure analysis (3 distinct failure modes, progressively fixed)
1. **HARDENED_USERCOPY stack buffer crash** (usercopy_abort, size 84) → fixed: lkrg_scan_module_memory kmalloc (v8.3.15)
2. **Symbol resolution failure** (nch: init err 2/-2) → fixed: version-gate copy_from_kernel_nofault→probe_kernel_read hook name (v8.3.16)
3. **Stack exhaustion** (BUG: stack guard page was hit, 240 usercopy_aborts, panic in scheduler) → **UNRESOLVED**: __getname() + deep ftrace-hook call chains exhaust the 16KB kernel stack on 5.4. Needs: (a) reduce hook nesting depth, (b) use per-CPU buffers instead of __getname, (c) or THREAD_SIZE increase investigation.

## 5.15 cell: FIXED and FULL GREEN
The HARDENED_USERCOPY sweep (v8.3.11–14) resolved the 5.15 panic:
- should_hide_path, count_hidden_subdirs, unlink_path_is_protected, is_hidden_proc_path: stack→__getname()
- hook_sysinfo, hooked_inet_bind, hook_openat2, hook_recvmsg, 8×readv/preadv iovec, 8×stat/statx: stack→kmalloc/get_user
- All marked notrace noinline

## 13/13 E2E Results (FULL GREEN cells)
| Cell | C1 | C2 | C3 | C4 | C5 | C6 | C7 | C8 | C9 | C10 | C11 | C12 | C13 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 6.1 (lab1) | ✅ | ✅ | 0 | hidden | 0 | ✅ | ✅ | SHELL_ROOT_OK | 1000→0 | 0 | 0 | 12 | 0 |
| 6.8 (lab2) | ✅ | ✅ | 0 | hidden | 0 | ✅ | ✅ | SHELL_ROOT_OK | 1000→0 | 0 | 0 | 12 | 0 |
| 5.15 (lab5) | ✅ | ✅ | 0 | hidden | 0 | ✅ | ✅ | SHELL_ROOT_OK | 1000→0 | 0 | 0 | 12 | 0 |

## Session commits (28 total)
Stealth: v8.1 (15 quick), v8.2 (9 medium), v8.2.1-2 (bugfixes), v8.3-8.3.2 (symbols, kallsyms, persistence)
5.4/5.15 compat: v8.3.3–v8.3.10 (in_irq, copy_from_kernel_nofault macro, vprintk_emit gate, ftrace_regs, kallsyms_lookup_name_fn, getname_kernel, FTRACE_OPS_FL_RECURSION enum)
HARDENED_USERCOPY: v8.3.11–v8.3.14 (21 sites: __getname + kmalloc + get_user)
5.4 init: v8.3.15 (lkrg scan kmalloc), v8.3.16 (probe_kernel_read hook name)

## Critic Grades (at HEAD abe86bb, before v8.3.2 fixes)
| Surface | Initial | Re-sweep |
|---|---|---|
| Module presence | C+ | **B** |
| Network/process | B− | **B−** |
| File/syscall | C | **C** |
| Self-defense | B− | **B** |
| Persistence | C | **D** → fixed v8.3.2 |
| Trigger/loader | C | **C** |
| Build artefacts | D | **C+** |

## Remaining for A+ (4 cells)
1. **5.4**: stack exhaustion — needs per-CPU buffers or hook-nesting reduction
2. **5.10 Debian**: snapshot.debian.org for headers
3. **5.13 PVE**: Proxmox ISO
4. **4.4 Photon + 3.10 RHEL**: kprobe pre_handler IP-redirect backend (docs/KPROBE_BACKEND.md)
5. **P6-P8**: detector stack (LKRG + Falco + Diamorphine) not started
