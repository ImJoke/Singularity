# Attack Surface Map

Living map of stealth surfaces audited by the agentic Red/Blue pipeline.
Claims become findings only after deterministic Oracle verification on clean vs armed VMs.

## Kernel visibility
- `/proc/modules`, `/sys/module`, `/proc/kallsyms`, `/proc/vmallocinfo`, `/proc/kcore`, taint.
- BPF/BTF module footprints, dynamic_debug, tracefs/kprobe_events.

## Filesystem metadata
- `stat`, `lstat`, `newfstatat`, `statx`, `getdents64`, `readdir`, Python `scandir`/`glob`.
- Hidden pattern `.cache_*`, module name, persistence paths; direct root read remains allowed by design.
- Compat/ia32 ABIs and handle-based access (`open_by_handle_at`).

## Process visibility
- `/proc/<pid>/{status,cmdline,maps,fd}`, ptrace attach, process-tree lineage, pid reuse.
- `/proc/locks`, scheduler and signal edge cases.

## Network procfs
- `/proc/net/{tcp,tcp6,udp,udp6}`, conntrack, socket inode references, hidden listen ports.

## Audit and logs
- `dmesg`, journald kernel log, `/var/log/{kern.log,syslog,audit/audit.log}`, taint, module-load audit records.

## Persistence and integrity
- Initrd/boot artifacts, loader scripts, systemd units, staged binary paths.
- `sha256sum`/AIDE/tripwire camouflage consistency and initrd metadata.

## Timing / side channels
- Latency or throughput differences caused by extra hook work on hidden names.


## Research notes — 2026-12-18T02:10:25Z

## Newly identified surfaces

### Tracing / tracefs
- `/sys/kernel/tracing/kprobe_events` and `/sys/kernel/debug/tracing/kprobe_events` may list kprobe events created by the module's ftrace hooks. The module hooks many functions (`audit_log_start`, `netlink_unicast`, `bpf_*`, `perf_*`, `__x64_sys_bpf`). If any hook is implemented via kprobe (especially on <4.17 kernels), the kprobe_events file will contain the symbol name. Even on ftrace-only kernels, dynamic_debug control may reference hooked functions.
- Hypothesis: armed VM will show hook symbols in tracefs; clean VM will not.

### BPF / BTF
- The module hooks `__x64_sys_bpf` to filter `BPF_BTF_GET_NEXT_ID` and `BPF_BTF_GET_FD_BY_ID` for a hidden BTF id. However, the hook only filters if `nch_hidden_btf_id` is set. If the module's BTF id is not correctly captured or if the hook is bypassed (e.g., via `__ia32_sys_bpf` on compat), enumeration may leak the module BTF entry.
- `/sys/kernel/btf` directory listing may still show the module name if the module is loaded and BTF is generated. The module's `hide_module` logic may not cover BTF sysfs entries.
- Hypothesis: armed VM may show a BTF entry for the module in `/sys/kernel/btf` or via raw bpf syscall; clean VM will not.

### Audit logging
- The module suppresses audit records containing `finit_module`, `init_module`, or module name via `audit_log_start` and `netlink_unicast` hooks. However, the suppression only applies when the current process is hidden or the payload matches. A module load from a non-hidden process may still produce an audit record if the payload doesn't contain the exact strings (e.g., different module path).
- Also, audit records may be written to disk via `auditd` before the netlink hook can drop them, or via `printk` to dmesg. The module hooks `audit_log_start` to return NULL for hidden processes, but if the loader is not hidden, the record may still be generated.
- Hypothesis: armed VM may still leak module-load audit records under certain conditions; clean VM will show them normally.

### Compat / ia32
- The module hooks `__ia32_sys_bpf` but does not filter BTF enumeration there. A 32-bit process calling `bpf(BPF_BTF_GET_NEXT_ID)` may bypass the filter and leak the hidden BTF id.
- Similarly, `__ia32_sys_stat` and `__ia32_sys_newfstatat` may not be hooked for boot camouflage, leaking initrd metadata to 32-bit tools.

### Timing side channels
- The module's hooks add overhead to syscalls like `stat`, `read`, `write`, `bpf`, `perf_event_open`. Measuring latency distributions for hidden vs control paths may reveal the presence of hooks (e.g., extra work for hidden names).
- Hypothesis: armed VM will show statistically significant latency differences for hidden-pattern paths vs control paths; clean VM will not.

### Persistence / initrd
- The module camouflages initrd hash/size via write hook on `sha256sum`/`aide`/`tripwire`. However, direct reads of the initrd file (e.g., `dd`, `cp`) or alternative hash tools (e.g., `b2sum`, `openssl dgst`) are not filtered and will reveal the modified content.
- Hypothesis: armed VM will show original hash via `sha256sum` but modified hash via `b2sum`; clean VM will show consistent hashes.
