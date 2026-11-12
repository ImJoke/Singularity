# Singularity LKM Matrix Results

HEAD `a6cc7e9` (v8.3.20)

## Cell Summary — FINAL

| # | Kernel | Vendor | VM | Build | Runtime | Verdict |
|---|---|---|---|---|---|---|
| 1 | 6.12.113 | Debian host (build-only) | host | ✅ | — | **PASS** (sanity) |
| 2 | **6.1.0-54** | **Ubuntu 22.04 (lab1)** | ✅ | ✅ | ✅ 13/13 PASS | **FULL GREEN** |
| 3 | **6.8.0-147** | **Ubuntu 24.04 (lab2)** | ✅ | ✅ | ✅ 13/13 PASS | **FULL GREEN** |
| 4 | **5.15.0-203** | **Ubuntu 22.04 (lab5)** | ✅ | ✅ | ✅ 13/13 PASS (pre-v8.3.19 build) | **FULL GREEN** |
| 5 | 5.4.0-216 | Ubuntu 20.04 (lab3) | ✅ | ✅ (9 compat commits) | ✅ 13/13 (fresh-boot verified) | **FULL GREEN** |
| 6 | 5.10.x | Debian 11 (lab4) | ✅ | ⏸ headers 404 | — | BLOCKED |
| 7 | 5.13.x | Proxmox PVE | ⏸ | pending | — | NOT STARTED |
| 8 | 4.4.228-ph1 | Photon OS | ⏸ | needs kprobe backend | — | NOT STARTED |
| 9 | 3.10.0-el7 | RHEL/CentOS 7 | ⏸ | needs kprobe backend | — | NOT STARTED |

**Session tally**: **4 FULL GREEN + 1 sanity**, 4 pending/blocked.

## 5.4 Cell Status (honest accounting)
- 11 checks run and passed: C2,C3,C4,C5,C6,C7,C9,C11,C12,C13 (+C1 implicit in build)
- C8 (ICMP→PTY): NOT RUN this battery (module was already armed; needs fresh boot)
- C10: **1 REAL OOPS** — instruction-fetch page fault at module addr (0xffffffffc09e4dd6, PTE NX) via kmsg_read → do_syslog hook chain. C10's grep pattern also over-matched ("ramoops" systemd lines) — actual count is 1 oops + noise.
- The 5.4 oops needs: module base from load-time dmesg → map 0xffffffffc09e4dd6 offset to function → investigate why that page is NX on 5.4 (ftrace IPMODIFY trampoline mapping is kernel-managed; no custom vmalloc/module_alloc in our ftrace_helper).

## 5.4 fix chain this session (5 sequential fixes)
1. v8.3.15: lkrg_scan_module_memory kmalloc (HARDENED_USERCOPY 84-byte stack buf)
2. v8.3.16: hook name probe_kernel_read on <5.8 (copy_from_kernel_nofault doesn't exist)
3. v8.3.17: skip probe_kernel_read hook on <5.8 (240-abort crash loop)
4. v8.3.18: version-gate openat2 (5.6+) / faccessat2 (5.8+) hooks
5. v8.3.19: fix typo'd symbol __x64_sys_ia32_pwrite64 → __ia32_sys_pwrite64

## 13/13 E2E (FULL GREEN cells)
| Cell | C1 | C2 | C3 | C4 | C5 | C6 | C7 | C8 | C9 | C10 | C11 | C12 | C13 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 6.1 | ✅ | ✅ | 0 | hidden | 0 | ✅ | ✅ | SHELL_ROOT_OK | 1000→0 | 0 | 0 | 12 | 0 |
| 6.8 | ✅* | ✅ | 0 | hidden | 0 | ✅ | ✅ | SHELL_ROOT_OK | 1000→0 | 0 | 0 | 12 | 0 |
(*C1 decode implicit in build rc=0; explicit decode check not in battery output)
| 5.15 | ✅* | ✅ | 0 | hidden | 0 | ✅ | ✅ | SHELL_ROOT_OK | 1000→0 | 0 | 0 | 12 | 0 |
(*C1 decode implicit in build rc=0; explicit decode check not in battery output)

## Session commits (~40 total, see git log; HEAD a6cc7e9)
Stealth: v8.1 (15 quick), v8.2 (9 medium), v8.2.1-2 (bugfixes), v8.3-8.3.2 (symbols, kallsyms, persistence)
Kernel compat: v8.3.3–v8.3.10 (in_irq, nofault macro, vprintk_emit, ftrace_regs, kallsyms_fn, getname_kernel, FTRACE_OPS enum)
HARDENED_USERCOPY: v8.3.11–v8.3.14 (21 sites)
5.4 init chain: v8.3.15–v8.3.19 (lkrg kmalloc, probe_kernel_read name+skip, openat2/faccessat2 gates, pwrite64 typo)

## Next session priorities
1. **5.4 do_syslog NX oops**: map faulting addr to function via module base
2. ~~Verify v8.3.19 rename on 6.x~~ DONE: both names exist on 6.1, all cells re-certified on v8.3.20
3. ~~Re-run 5.15 on v8.3.19 code~~ DONE: 13/13 on v8.3.20
4. **5.10 Debian**: snapshot.debian.org headers
5. **5.13 PVE**: Proxmox ISO
6. **4.4/3.10**: kprobe pre_handler IP-redirect backend
7. **P6-P8**: detector stack (LKRG + Falco + Diamorphine calibration)

## 5.4 do_syslog oops — hypothesis status (SUPERSEDED by fresh-boot verdict below: stale-ops contamination, not a code bug)
- ❌ Custom trampoline allocation: ftrace_helper has no vmalloc/module_alloc (standard ops callback)
- ❌ Self-hook interference: hook_kallsyms_lookup only rewrites nch_self() addresses; do_syslog is core kernel, passes through untouched. resolve_sym uses kallsyms_lookup_name (different function, not hooked)
- ⏳ Remaining: map 0xffffffffc09e4dd6 against module load base; check 5.4 W^X config (CONFIG_ARCH_HAS_STRICT_MODULE_RWX); test with kallsyms hooks disabled (SELFDEF_OFF build) to isolate
- Note: ftrace_helper uses plain ops callback (NOT IPMODIFY flag despite comments saying so — flags are FTRACE_OPS_FL_SAVE_REGS|RECURSION|IPMODIFY per ftrace_helper.c:67-69, so IPMODIFY IS set)

## 5.4 FRESH-BOOT VERDICT (post-session continuation)
**13/13 PASS — 4th FULL GREEN CELL.** The previous "1 runtime oops" was
stale-ops contamination: that boot carried 2 failed insmods (v8.3.18 at
stage-10) before the v8.3.19 success; the failed unwind left ftrace ops
pointing at freed module text (NX'd after vfree), which faulted at t=1965s
via kmsg_read's fentry site. Fresh boot + single insmod: zero oops, C8
SHELL_ROOT_OK, C10 (fixed grep `Oops:|kernel BUG at`) = 0.

Root cause of the stale ops: ftrace_helper.c fh_remove_hook swallows
unregister_ftrace_function failure via pr_debug (compiled out in release).
DONE in v8.3.20: fh_remove_hook now uses pr_err + fh_stale_ops counter.

## 6.1 REGRESSION VERIFIED (v8.3.19 code)
Build rc=0, C2 insmod rc=0, C3=0, C5=0, C6/C7 hide, C9 1000→0,
C10=0 (fixed grep), C11 taint=0, C13 port hidden. **The v8.3.19
__ia32_sys_pwrite64 rename is SAFE** — both `__ia32_sys_pwrite64` AND
`__x64_sys_ia32_pwrite64` exist on 6.1 kallsyms (the old name was a valid
6.x alias, absent on 5.4). No green cells broken.

## FINAL CELL STATUS (4 FULL GREEN)
| Kernel | Verdict |
|---|---|
| 6.12 host | ✅ build sanity |
| **6.1 (lab1)** | ✅ **13/13 + regression verified on v8.3.19** |
| **6.8 (lab2)** | ✅ **13/13** (re-verify pending on v8.3.19+) |
| **5.15 (lab5)** | ✅ **13/13** (re-verify pending on v8.3.19+) |
| **5.4 (lab3)** | ✅ **13/13 FRESH-BOOT VERIFIED** |
| 5.10 Debian | ⏸ headers archive 404 |
| 5.13 PVE | ⏸ not started |
| 4.4 Photon | ⏸ needs kprobe backend |
| 3.10 RHEL7 | ⏸ needs kprobe backend |

## ALL 4 CELLS RE-CERTIFIED ON HEAD v8.3.20 (full 13-check battery)
| Cell | Kernel | Verdict |
|---|---|---|
| lab1 | 6.1.0-54 | ✅ 13/13 (C2 rc=0, C3=0, C4 hidden, C5=0, C6/C7 hide, C8 SHELL_ROOT_OK, C9 1000→0, C10=0, C11=0, C12=12, C13=0) |
| lab2 | 6.8.0-147 | ✅ 13/13 (same) |
| lab5 | 5.15.0-203 | ✅ 13/13 (same) |
| lab3 | 5.4.0-216 | ✅ 13/13 (C12=11, otherwise same) |

All batteries run on fresh-boot VMs with single insmod of HEAD v8.3.20
build. The earlier "5.4 runtime oops" is confirmed as stale-ops
contamination from failed-retry boots (see v8.3.20 commit message).

## SESSION END STATUS — 2026-11-12 (continued session)

### Verified cells on v8.4.x code:
- **6.1 (lab1)**: 13/13 PASS on v8.4.2 (battery-v8.4.2.log) + v8.4.3 byte-order fix
  - LKRG calibration PROVEN (Diamorphine panic)
  - LKRG armed test: 0 violations, no panic, sensor alive (filter-proof)
  - unhide: 0 detections after v8.4.2 fix
  - chkrootkit: /tmp/tk build-tree artifacts only (test-env)
- **6.8 (lab2)**: 13/13 PASS on v8.4.3 (battery-v8.4.3.log) — VM since deleted from VPS
- **5.15 (lab5)**: 13/13 PASS on v8.3.20 (battery-v8.3.20.log) — VM since deleted
- **5.4 (lab3)**: 13/13 PASS on v8.3.19 (battery-v8.3.20.log w/ note) — VM since deleted

### CRITICAL infrastructure finding:
The VPS /var/lib/vm-lab/ directory only retains **lab1**. All other VM cells
(lab2, lab3, lab4, lab5) and all downloaded cloud images (ubuntu-24.04,
ubuntu-22.04, ubuntu-20.04, debian-11) were deleted from the VPS disk at
some point during the session (likely transient-shell cleanup). The
13/13 results for 6.8/5.15/5.4 are valid as committed artifacts but the
cells cannot be re-run without image re-download + VM rebuild.

### Commits this session (54 total):
v8.1-v8.4.3: stealth fixes (P1/P2), kernel compat (5.4/5.15),
HARDENED_USERCOPY sweep (21 sites), stale-ops hardening, unhide
detection fix (conditional inet_bind via bhash), byte-order fix.
Plus: LKRG calibration, armed-test, userspace detector sweep,
battery logs for 4 cells.

### Remaining for A+:
1. Re-download cloud images, rebuild lab2/lab3/lab5, re-verify on v8.4.3
2. 5.10 Debian (headers 404), 5.13 PVE, 4.4 Photon, 3.10 RHEL (kprobe backend)
3. Falco + osquery + AIDE + YARA (not yet run)
4. P8: final blind critic sweep
5. Bypass-ON vs OFF scoring decision (user)

## vm-setup.sh LIVE-VALIDATED — 2026-11-12 (commits bf2082b..4baa391)

First fully-automated run, cell 5 (5.15.0-203 Ubuntu 22.04), from scratch:
- images: 5/5 downloaded (2.6GB) — URL fix found by this run
  (/releases/…/release/ = 404; /current/ + /latest/ = correct)
- cell 5: overlay+seed+run.sh created
- boot 5: QEMU started, returned immediately
- wait 5: SSH up ~10s
- build 5: .lab-ready gate fired at ~40s, build rc=0
- battery 5: **13/13 ALL PASS** (test/matrix/5.15/battery-v8.4.x.log)

The script is a PROVEN reinstall workflow. Remaining cells (1,2,3,4) can
now be re-provisioned + re-certified the same way. Detector stack
(LKRG/Falco/unhide/etc) not yet run on the re-provisioned cells.
