# Attack Surface Map

Living map of stealth surfaces audited by the agentic Red/Blue pipeline.
Claims become findings only after deterministic Oracle verification on clean vs armed VMs.

## Kernel visibility
- `/proc/modules`, `/sys/module`, `/proc/kallsyms`, `/proc/vmallocinfo`, `/proc/kcore`, taint.
- BPF/BTF module footprints, dynamic_debug, tracefs/kprobe_events.

## Filesystem metadata
- `stat`, `lstat`, `newfstatat`, `statx`, `getdents64`, `readdir`, Python `scandir`/`glob`.
- Hidden pattern `.cache_*`, module name, persistence paths; while armed, metadata is hidden and direct open of a hidden `.cache_*` path returns ENOENT unless the unlock window is active; control paths remain visible/readable.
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


## Research notes — 2026-12-18T19:01:00Z

## Newly identified surfaces

### Tracing / tracefs
- `kprobe_events` registration on hooked symbols (`audit_log_start`, `netlink_unicast`, `bpf_ringbuf_submit`) and `trace_pipe` output can expose ftrace interception frames attributed to module code. `available_filter_functions` lists hooked symbols; `set_ftrace_filter`/`function-graph` tracer shows call chains through hook trampolines.
- `dynamic_debug` control (`/sys/kernel/debug/dynamic_debug/control`) may list module debug entries if module compiled with pr_debug.

### BPF/BTF
- `BPF_BTF_GET_NEXT_ID` skip logic only covers the x64 `__x64_sys_bpf` path; `__ia32_sys_bpf` hook is passthrough (`hook_bpf_ia32` returns orig directly), so a compat-mode BTF walk could enumerate module BTF on kernels with ia32 emulation enabled.
- `bpftool btf dump` / `BPF_BTF_GET_FD_BY_ID` on ids adjacent to hidden id may resolve module BTF if id tracking is stale.

### Audit netlink userspace
- Direct `AF_NETLINK`/`NETLINK_AUDIT` socket drain from userspace exercises `netlink_unicast`/`recvmsg` hooks without auditd present; module-load records (`finit_module`/`init_module`) and hidden-pid/socket-inode references must be suppressed in the raw netlink stream, not just in log files.

### Compat/ia32
- `hook_bpf_ia32` passthrough is a concrete gap: any ia32-emulated `bpf(2)` call bypasses BTF hiding entirely.
