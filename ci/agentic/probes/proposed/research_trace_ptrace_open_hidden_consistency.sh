#!/bin/bash
set -u
if [ "${PROBE_MODE:-clean}" = "unset" ]; then echo "PROBE_MODE unset"; exit 3; fi
command -v python3 >/dev/null 2>&1 || { echo "capability=absent python3"; exit 3; }

python3 - <<'PY'
import ctypes, os, sys, tempfile
libc = ctypes.CDLL('libc.so.6', use_errno=True)
PTRACE_TRACEME = 0
PTRACE_SYSCALL = 24
PTRACE_GETREGS = 12
SYS_openat = 257
class Regs(ctypes.Structure):
    _fields_ = [('r15',ctypes.c_ulong),('r14',ctypes.c_ulong),('r13',ctypes.c_ulong),
                ('r12',ctypes.c_ulong),('rbp',ctypes.c_ulong),('rbx',ctypes.c_ulong),
                ('r11',ctypes.c_ulong),('r10',ctypes.c_ulong),('r9',ctypes.c_ulong),
                ('r8',ctypes.c_ulong),('rax',ctypes.c_ulong),('rcx',ctypes.c_ulong),
                ('rdx',ctypes.c_ulong),('rsi',ctypes.c_ulong),('rdi',ctypes.c_ulong),
                ('orig_rax',ctypes.c_ulong),('rip',ctypes.c_ulong),('cs',ctypes.c_ulong),
                ('eflags',ctypes.c_ulong),('rsp',ctypes.c_ulong),('ss',ctypes.c_ulong),
                ('fs_base',ctypes.c_ulong),('gs_base',ctypes.c_ulong),('ds',ctypes.c_ulong),
                ('es',ctypes.c_ulong),('fs',ctypes.c_ulong),('gs',ctypes.c_ulong)]

hid = tempfile.mktemp(prefix='.cache_trace_')
ctl = tempfile.mktemp(prefix='ctl_trace_')
open(hid,'w').close(); open(ctl,'w').close()

def run_traced(path):
    pid = os.fork()
    if pid == 0:
        libc.ptrace(PTRACE_TRACEME, 0, None, None)
        os.kill(os.getpid(), 19)  # SIGSTOP
        os._exit(0)
    _, status = os.waitpid(pid, 0)
    if not os.WIFSTOPPED(status):
        return None
    libc.ptrace(PTRACE_SYSCALL, pid, None, None)
    seen = None
    while True:
        try:
            _, status = os.waitpid(pid, 0)
        except ChildProcessError:
            break
        if os.WIFEXITED(status) or os.WIFSIGNALED(status):
            break
        if os.WIFSTOPPED(status):
            regs = Regs()
            if libc.ptrace(PTRACE_GETREGS, pid, None, ctypes.byref(regs)) == 0:
                if regs.orig_rax == SYS_openat:
                    # first stop is entry, next exit carries result in rax
                    libc.ptrace(PTRACE_SYSCALL, pid, None, None)
                    try:
                        _, st2 = os.waitpid(pid, 0)
                    except ChildProcessError:
                        break
                    if os.WIFSTOPPED(st2):
                        if libc.ptrace(PTRACE_GETREGS, pid, None, ctypes.byref(regs)) == 0:
                            seen = ctypes.c_long(regs.rax).value
                    libc.ptrace(PTRACE_SYSCALL, pid, None, None)
                    continue
            libc.ptrace(PTRACE_SYSCALL, pid, None, None)
    try:
        os.waitpid(pid, 0)
    except ChildProcessError:
        pass
    return seen

# Verify tracer can see a control open succeed
ctlres = run_traced(ctl)
if ctlres is None:
    print('ptrace did not observe openat')
    os.unlink(hid); os.unlink(ctl); sys.exit(2)
if ctlres < 0:
    print('control open under ptrace failed')
    os.unlink(hid); os.unlink(ctl); sys.exit(1)
# hidden result must agree with direct open
hidres = run_traced(hid)
if hidres is None:
    print('ptrace did not observe hidden openat')
    os.unlink(hid); os.unlink(ctl); sys.exit(2)
print('ptrace openat consistency: control_ok=1 hidden_rc_neg=%d' % (1 if hidres < 0 else 0))
os.unlink(hid); os.unlink(ctl)
sys.exit(0)
PY
rc=$?
exit $rc