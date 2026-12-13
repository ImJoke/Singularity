# round 53 battery logs — per-kernel, run from an unarmed guest start
# (battery C2 insmod loads the module; pre-flight asserts kcore/taint baseline)
# 6.8.0-147  : 41 pass / 0 fail / 4 skip  (battery-6.8-r53.log == bat68)
# 6.12.121   : 45 pass / 0 fail / 4 skip
# 5.4.0-216  : 38 pass / 0 fail / 6 skip
# 4.4.0-210  : 24 pass / 7 fail / 11 skip (first armed run for 4.4; see commit
#   4c6cf4b for the per-fix list and the remaining P6 gap)

# 4.4 remaining P6 gaps (measured, not faked):
#  - dmesg banner suppression (net: built/cache_len visible)
#  - hidden-path oracle for statfs/chmod/xattr/name_to_handle_at family
#  - open_by_handle_at hidden inode
#  - ia32 stat64 (oldstat 106 path reads user string in INT3 context;
#    strncpy_from_user pagefault_disable fail-open)
#  - kcore/vmallocinfo deny unreliable after loader relay leak:
#    UMH_WAIT_EXEC on 4.4 pins delayed_fput -> /dev/shm/.cache_ld stays
#    ETXTBSY for minutes and pre_handlers go fail-open (guard decrement fix
#    removes the permanent pin but the relay leak remains).
#  - c2_negative legs fail while that leak is live; C8 itself passes.
