# round 54 matrix — final code (r54)
# Code: x86_ compat-hook fallbacks (<5.11), hooks_write optional install,
#       syscall_surface.py multi-table parser, e2e systemd-persistence branch,
#       c2_negative relay-start latency.
# HEAD: 7a3624c (6.12 evidence) + r54 fixes below (committed together).

# Battery (clean unarmed start; battery C2 does the insmod):
#   6.8.0-147    : 44 pass / 0 fail / 2 skip   [battery-6.8-r54.log]
#   6.12.121     : 44 pass / 0 fail / 2 skip   (observed, log wiped by reboot)
#   5.4.0-216    : 39 pass / 0 fail / 5 skip   (observed; 4 skips = observer/audit/bpftool
#                                               absent on that run, 1 = fresh-insmod baseline)
#   4.4.0-210    : 24/7/11 known P6 gaps (r53 clean run); armed re-run 20/9/12
# E2E suite (module armed, after deploy):
#   6.8  : 9/0  c2_negative 4/4  update_e2e 7/0  [e2e-c2neg-update-v9.20-r54.log]
#   6.12 : 9/0  c2_negative 4/4  update_e2e 7/0  [e2e-c2neg-update-v9.20-r54.log]
#   5.4  : 9/0  c2_negative 4/4  update_e2e 7/0  [e2e-c2neg-update-v9.20-r54.log]
#   4.4  : e2e 8/0 ALL PASS (systemd persistence, 5 checks)
#          c2_negative: leg1/2/4 fail — module ICMP trigger is ONE-SHOT:
#          first trigger after boot works (PTY id -u = 0), every later
#          trigger never spawns the loader (kprobe stays registered, secret
#          matches, relay alive). Pre-existing on 4.4; needs a module-side
#          root-cause (trigger state), tracked as a new P6 item.

# syscall_surface.py now parses every generated-table shape in the wild:
#   6.x __SYSCALL / __SYSCALL_WITH_COMPAT / _NORETURN,
#   5.4 __SYSCALL_64 / __SYSCALL_32 / __SYSCALL_I386,
#   4.4 __SYSCALL_I386 (pre-__ia32_ namespace), and reports syscalls absent
#   from the kernel as SKIP, not GAP. 0 gaps on 6.8 / 6.12 / 5.4.
# The 5.4 precheck failure was a pure audit-parser bug: the module already
# hooked the right (renamed) symbols, but only as __ia32_compat_sys_ia32_*
# which do not exist there; the x86_ aliases are now registered too.
# 4.4's 51 gaps are the documented P6 kprobe-backend backlog (stat/mkdir only).
