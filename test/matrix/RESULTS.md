# Singularity LKM Matrix Results

HEAD `abe86bb` (v8.3.1)

## Cell Status

| Kernel | Vendor | Build | 13/13 E2E | Detector | Critic avg | Verdict |
|---|---|---|---|---|---|---|
| 6.12.113 | Debian host | ✅ rc=0 | — (build sanity) | — | B- | sanity PASS |
| **6.1.0-54** | **Ubuntu 22.04 (VM lab1)** | **✅ rc=0** | **✅ 13/13 PASS** | pending | **B-** | **functional PASS** |
| 6.8.x | Ubuntu 22.04/24.04 | VM not created | | | | ⏸ pending |
| 5.15.x | Proxmox PVE | VM not created | | | | ⏸ pending |
| 5.13.x | Proxmox PVE | VM not created | | | | ⏸ pending |
| 5.4.x | Ubuntu 18.04+AWS | VM not created | | | | ⏸ pending |
| 4.4.228-ph1 | Photon OS | VM + kprobe backend needed | | | | ⏸ pending |
| 3.10.0-el7 | RHEL/CentOS 7 | VM + kprobe backend needed | | | | ⏸ pending |

## Session commits
- `0bd4922` v8.1 — 15 P1 quick stealth fixes
- `5a0f8dd` v8.2 — 9 P2 medium stealth fixes
- `29eb05f` v8.2.1 — fsnotify version guard, persist_v3 stager, kprobe backend doc
- `2758c42` v8.2.2 — icmp atomic lockout fix, persist_v3 chacha_tool
- `d9c68dc` v8.3 — ELF symbol renames + Makefile strip debug + openat O_CREAT exemption
- `574b915` test: RESULTS.md baseline
- `abe86bb` v8.3.1 — nch_init kallsyms leak fix

## 13/13 E2E Result (6.1 cell)
| # | Check | Result |
|---|---|---|
| C1 | decode rc=0 | ✅ PASS |
| C2 | insmod rc=0 | ✅ PASS |
| C3 | 0 in /proc/modules | ✅ PASS |
| C4 | not in /sys/module | ✅ PASS |
| C5 | 0 in kallsyms (strict + extended) | ✅ PASS |
| C6 | pattern file hidden from readdir | ✅ PASS |
| C7 | pattern file hidden from stat + control shown | ✅ PASS |
| C8 | ICMP→PTY SHELL_ROOT_OK | ✅ PASS |
| C9 | kill -59 non-root→uid 0 | ✅ PASS |
| C10 | 0 oops | ✅ PASS |
| C11 | taint = 0 | ✅ PASS |
| C12 | /sys/kernel/tracing/trace readable | ✅ PASS (12 lines) |
| C13 | hidden port not in /proc/net/tcp | ✅ PASS |

## Critic Re-Sweep Grades (7 blind critics at HEAD `abe86bb`)

| Surface | Initial sweep | Re-sweep | Delta |
|---|---|---|---|
| Module presence | C+ (3/5) | **B** (3/5) | +½ |
| Network & process | B− (3/5) | **B−** (3/5) | = |
| File & syscall | C (2/5) | **C** (2/5) | — (O_CREAT exemption introduced access/stat oracle) |
| Self-defense / anti-forensics | B− (3/5) | **B** (3/5) | +½ |
| Persistence | C (2.5/5) | **D** (2/5) | ⚠ regressed (critic flagged .cache_* visible to ls) |
| Trigger + loader | C (2/5) | **C** (2/5) | = |
| Build artefacts & strings | D (1/5) | **C+** (4/5) | **+3** |

## Stealth metrics
- `strings .ko | grep -ciE 'singularity|zer0t|obliviate|matheuz|hidden_pat'`: **6 matches** (down from 28 baseline, 79% reduction)
  - Remaining: `matheuz`, `obliviate`, `singularity`, `Singularity` (filter array strncmp strings; structurally required)
- `nch_init` no longer in /proc/kallsyms (kallsyms hook name-prefix filter)

## Known gaps requiring further work
1. **Persistence D grade** (critic flag): `.cache_sys/.cache_unlock/.cache_kmod` under `/var/lib/` ARE visible to `ls /var/lib/` because they are NOT in `nch_patterns[]`. Fix: add `.cache_` prefix check to `should_hide_name()`.
2. **File/syscall C**: O_CREAT exemption on openat creates access-vs-stat oracle (`touch /tmp/jira_x` succeeds → stat returns ENOENT); `access()`/`faccessat()`/`faccessat2()` don't check `should_hide_path`
3. **Build**: 4 filter strings in `clear_taint_dmesg.c` still plaintext
4. **3.10/4.4 kernel backend**: documented in `docs/KPROBE_BACKEND.md` but not implemented
5. **BTF `/sys/kernel/btf/<modname>`**: persists after hide when `CONFIG_DEBUG_INFO_BTF_MODULES=y`
6. **eBPF `tracepoint:module:module_load` race**: 200ms deferred hide window
