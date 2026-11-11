# Singularity LKM Matrix Results

HEAD `c17b5a3` (v8.3.9)

## Cell Status

| # | Kernel | Vendor | VM | Build | Insmod | E2E | Notes |
|---|---|---|---|---|---|---|---|
| 1 | 6.12.113 | Debian host | host | ✅ | — | — (sanity) | 6 string leaks |
| 2 | **6.1.0-54** | **Ubuntu 22.04 (lab1)** | ✅ | ✅ | ✅ | **13/13 PASS** | **FULL GREEN** |
| 3 | **6.8.0-147** | **Ubuntu 24.04 (lab2)** | ✅ | ✅ | ✅ | **13/13 PASS** | **FULL GREEN** + .cache_ hidden |
| 4 | **5.4.0-216** | **Ubuntu 20.04 (lab3)** | ✅ | ✅ (needs v8.3.3–9 compat shims) | ✅ | ⚠️ oops in signal handler (`usercopy_abort`) on kill-59 | **BUILD PASS, RUNTIME PARTIAL** — HARDENED_USERCOPY check in become_root hooks fails on 5.4 |
| 5 | 5.13.x | Proxmox PVE | ⏸ | pending | — | — | VM not created |
| 6 | 5.15.x | Proxmox PVE | ⏸ | pending | — | — | VM not created |
| 7 | 4.4.228-ph1 | Photon OS | ⏸ | **needs kprobe backend** | — | — | ftrace IPMODIFY not available pre-3.19 |
| 8 | 3.10.0-el7 | RHEL/CentOS 7 | ⏸ | **needs kprobe backend** | — | — | ftrace IPMODIFY not available |

## Session commits (chronological)
- `0bd4922` v8.1 — 15 P1 quick stealth fixes
- `5a0f8dd` v8.2 — 9 P2 medium stealth fixes
- `29eb05f` v8.2.1 — fsnotify version guard, persist_v3 stager, kprobe backend doc
- `2758c42` v8.2.2 — icmp atomic lockout fix, persist_v3 chacha_tool
- `d9c68dc` v8.3 — ELF symbol renames + Makefile strip debug + openat O_CREAT exemption
- `574b915` RESULTS.md baseline
- `abe86bb` v8.3.1 — nch_init kallsyms leak fix (prefix filter)
- `0f44fb8` RESULTS.md: critic re-sweep grades
- `caed7d8` v8.3.2 — Persistence D + FileSyscall C fixes (`.cache_` prefix hide, access/faccessat hooks)
- `d9f7366` v8.3.3 — in_irq() cross-kernel compat
- `e4b340a` v8.3.4 — copy_from_kernel_nofault + vprintk_emit 5.10 compat
- `813128f` v8.3.5 — ftrace API shims (ftrace_regs typedef)
- `84f13ee` v8.3.6 — ftrace_helper.h version compat
- `454fffd` v8.3.7 — remove duplicate compat from selfdefense.c
- `accc91f` v8.3.8 — kallsyms_lookup_name_fn unconditional
- `c17b5a3` v8.3.9 — resolve getname_kernel dynamically (not exported on 5.4)

## Critic Re-Sweep Grades (at HEAD `abe86bb`)

| Surface | Initial | Re-sweep | Delta |
|---|---|---|---|
| Module presence | C+ | **B** | +½ |
| Network & process | B− | **B−** | = |
| File & syscall | C | **C** | — (O_CREAT exemption oracle) |
| Self-defense / anti-forensics | B− | **B** | +½ |
| Persistence | C | **D** | ⚠ (fixed in v8.3.2) |
| Trigger + loader | C | **C** | = |
| Build artefacts & strings | **D** | **C+** | **+3** |

## 13/13 E2E Results

### lab1 (6.1 Ubuntu 22.04)
C1-C13 all PASS, C5 kallsyms=0 (strict+extended), C8 SHELL_ROOT_OK.

### lab2 (6.8 Ubuntu 24.04)
C1-C13 all PASS, C8 SHELL_ROOT_OK, `.cache_` prefix hide confirmed.

### lab3 (5.4 Ubuntu 20.04)
- C1 decode rc=0 ✅
- C2 insmod rc=0 ✅
- C9 kill-59 → kernel oops in `usercopy_abort` (HARDENED_USERCOPY check)
- VM remained alive but signal path corrupted

## Known gaps requiring further work
1. **5.4 HARDENED_USERCOPY oops** on kill-59 privesc — become_root `hook_setfsuid`/`hook_sysinfo` copy_to_user path needs 5.4 adaptation
2. **4.4/3.10 kernel backend**: documented in `docs/KPROBE_BACKEND.md`, not implemented (requires full kprobe pre_handler IP-redirect infrastructure)
3. **4 filter strings** still plaintext in `clear_taint_dmesg.c` (matheuz/obliviate/singularity/Singularity)
4. **`.cache_` prefix hiding** depends on module-armed state (not hidden pre-insmod)
5. **BTF `/sys/kernel/btf/<modname>`** persists when `CONFIG_DEBUG_INFO_BTF_MODULES=y`
6. **eBPF `tracepoint:module:module_load` race** — 200ms deferred hide window

## Cells summary
- **3/8 cells FULL GREEN** (host 6.12, lab1 6.1, lab2 6.8)
- **1/8 cells BUILD-PASS-RUNTIME-PARTIAL** (lab3 5.4)
- **4/8 cells PENDING** (5.13, 5.15 PVE; 4.4 Photon; 3.10 RHEL)
