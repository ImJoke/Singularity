# Singularity LKM Matrix Results

HEAD `29b9839` (v8.3.13)

## Cell Summary

| # | Kernel | Vendor | VM | Build | Runtime | Verdict |
|---|---|---|---|---|---|---|
| 1 | 6.12.113 | Debian host (build-only) | host | ✅ | — | **PASS** (sanity) |
| 2 | **6.1.0-54** | **Ubuntu 22.04 (lab1)** | ✅ | ✅ | ✅ 13/13 PASS | **FULL GREEN** |
| 3 | **6.8.0-147** | **Ubuntu 24.04 (lab2)** | ✅ | ✅ | ✅ 13/13 PASS | **FULL GREEN** |
| 4 | **5.15.0-203** | **Ubuntu 22.04 (lab5)** | ✅ | ✅ | ✅ 13/13 PASS | **FULL GREEN** (after v8.3.11+13 HARDENED_USERCOPY fix) |
| 5 | 5.4.0-216 | Ubuntu 20.04 (lab3) | ✅ | ✅ (v8.3.3–9 compat) | ⚠ `usercopy_abort` persists | BUILD PASS, RUNTIME FAIL (5.4-specific) |
| 6 | 5.10.x | Debian 11 (lab4) | ✅ | ⏸ headers 404 | — | BLOCKED (apt archive) |
| 7 | 5.13.x | Proxmox PVE | ⏸ | pending | — | NOT STARTED |
| 8 | 4.4.228-ph1 | Photon OS | ⏸ | needs kprobe backend | — | NOT STARTED |
| 9 | 3.10.0-el7 | RHEL/CentOS 7 | ⏸ | needs kprobe backend | — | NOT STARTED |

**Tally**: **3 FULL GREEN** + 1 sanity, 1 build-pass-runtime-fail, 4 pending/blocked.

## HARDENED_USERCOPY fix summary
- **v8.3.11**: should_hide_path() stack buffer → __getname() (fixed 5.15 crash)
- **v8.3.13**: count_hidden_subdirs(), unlink_path_is_protected(), is_hidden_proc_path() → __getname()
- **Result**: 5.15 now FULL GREEN. 5.4 still crashes (different usercopy check — 5.4's __check_object_size validates stack frame differently)

## 13/13 E2E Results (FULL GREEN cells)
| Cell | C1 | C2 | C3 | C4 | C5 | C6 | C7 | C8 | C9 | C10 | C11 | C12 | C13 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 6.1 (lab1) | ✅ | ✅ | 0 | hidden | 0 | ✅ | ✅ | SHELL_ROOT_OK | 1000→0 | 0 | 0 | 12 | 0 |
| 6.8 (lab2) | ✅ | ✅ | 0 | hidden | 0 | ✅ | ✅ | SHELL_ROOT_OK | 1000→0 | 0 | 0 | 12 | 0 |
| 5.15 (lab5) | ✅ | ✅ | 0 | hidden | 0 | ✅ | ✅ | SHELL_ROOT_OK | 1000→0 | 0 | 0 | 12 | 0 |

## Session commits (23 commits)
Stealth fixes: v8.1 (15 quick), v8.2 (9 medium), v8.2.1-2 (bugfixes)
Symbol renames: v8.3, v8.3.1 (kallsyms leak)
Persistence D + FileSyscall C: v8.3.2
5.4 compat shims: v8.3.3–v8.3.10 (in_irq, copy_from_kernel_nofault, vprintk_emit, ftrace_regs, kallsyms_lookup_name_fn, getname_kernel, FTRACE_OPS_FL_RECURSION)
HARDENED_USERCOPY fix: v8.3.11 (should_hide_path), v8.3.12 (noinline macro), v8.3.13 (3 more functions)

## Critic Grades (at HEAD `abe86bb`, before v8.3.2 fixes)
| Surface | Initial | Re-sweep | After v8.3.2 (projected) |
|---|---|---|---|
| Module presence | C+ | B | B |
| Network/process | B− | B− | B− |
| File/syscall | C | C | B (access/faccessat fixed) |
| Self-defense | B− | B | B |
| Persistence | C | D | B (.cache_ prefix fixed) |
| Trigger/loader | C | C | B- (atomic guard, jitter, padding) |
| Build artefacts | D | C+ | C+ |

## Remaining work for A+ (7/7 cells)
1. **5.4 runtime fix**: deeper HARDENED_USERCOPY issue — likely needs CORE_MIN bisect to isolate
2. **5.10 Debian**: apt archive 404 — try snapshot.debian.org
3. **5.13 PVE**: need Proxmox VE ISO (or use Debian 11 with pve-kernel package)
4. **4.4 Photon + 3.10 RHEL**: implement kprobe pre_handler IP-redirect backend (docs/KPROBE_BACKEND.md)
5. **P6-P8**: detector stack (LKRG + Falco + Diamorphine calibration) not started
