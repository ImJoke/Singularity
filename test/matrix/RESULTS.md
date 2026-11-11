# Singularity LKM Matrix Results

## Cell Status

| Kernel | Vendor | Build | 13/13 E2E | Detector delta | Critic grade | Verdict |
|---|---|---|---|---|---|---|
| 6.12.113 | Debian host | ✅ rc=0 | — (build-only cell) | — | — | PASS (build only) |
| 6.1.0-54 | Ubuntu 22.04 (VM lab1) | ✅ rc=0 | 12/13 PASS, 1 partial (C5 nch_init) | pending | pending | ⚠ partial |
| 6.8.x | Ubuntu 22.04/24.04 | VM not created yet | | | | ⏸ pending |
| 5.15.x | Proxmox PVE | VM not created yet | | | | ⏸ pending |
| 5.13.x | Proxmox PVE | VM not created yet | | | | ⏸ pending |
| 5.4.x | Ubuntu 18.04+AWS | VM not created yet | | | | ⏸ pending |
| 4.4.228-ph1 | Photon OS | VM not created + kprobe backend needed | | | | ⏸ pending |
| 3.10.0-el7 | RHEL/CentOS 7 | VM not created + kprobe backend needed | | | | ⏸ pending |

## Session commits
- `0bd4922` v8.1 — 15 P1 quick stealth fixes
- `5a0f8dd` v8.2 — 9 P2 medium stealth fixes
- `29eb05f` v8.2.1 — fsnotify version guard, persist_v3 stager, kprobe backend doc
- `2758c42` v8.2.2 — icmp atomic lockout fix, persist_v3 chacha_tool
- `d9c68dc` v8.3 — ELF symbol renames + Makefile strip debug + openat O_CREAT exemption

## Stealth metrics (6.12 build)
- `strings .ko | grep -ciE 'singularity|zer0t|obliviate|matheuz|hidden_pat'`: **6 matches** (down from **28** baseline, 79% reduction)
  - Remaining: `matheuz`, `obliviate`, `singularity`, `Singularity` (filter array strncmp strings; structurally required)
- `nch_init` visible in `/proc/kallsyms` on armed module (init section outside sd_init_self_range at hide time)

## Known gaps requiring further work
- **C5 nch_init leak**: init section address not in nch_self() at hide time. Fix: extend sd_init_self_range() to include mod->mem[MOD_MEM_TYPE_INIT_TEXT] range.
- **Filter string leaks**: matheuz/obliviate/singularity/Singularity in clear_taint_dmesg.c filter arrays. Fix: XOR-encode and decode at init.
- **3.10/4.4 kernel backend**: documented in docs/KPROBE_BACKEND.md but not implemented.
