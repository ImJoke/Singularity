#ifndef NCH_PORTABLE_H
#define NCH_PORTABLE_H
#include <linux/version.h>
#include <linux/types.h>

/* API shims for kernels this tree still builds against (4.4+). One shared
 * definition instead of per-file static copies that drift apart. */

/* get_random_u32() landed in 4.11; older kernels call it get_random_int()
 * with the same contract. */
#if LINUX_VERSION_CODE < KERNEL_VERSION(4,11,0)
#include <linux/random.h>
static inline u32 get_random_u32(void)
{
    return (u32)get_random_int();
}
#endif

/* <3.19 has no ktime_get_real_seconds(); 3.10 also has no time64_t, so
 * return u64 (callers assign to u64 / divide with div64_u64). Include ktime.h
 * first: RHEL 3.10 declares getnstimeofday as static inline via its backported
 * timekeeping.h included there, while upstream 3.10 has it extern in time.h. */
#include <linux/time.h>
#include <linux/ktime.h>
#if LINUX_VERSION_CODE < KERNEL_VERSION(3,19,0)
static inline u64 ktime_get_real_seconds(void)
{
    struct timespec ts;
    getnstimeofday(&ts);
    return (u64)ts.tv_sec;
}
#endif

/* ktime_get_seconds() is not in the 3.10 headers; the trigger cooldown only
 * needs a monotonic second counter, so derive one locally. */
#if LINUX_VERSION_CODE < KERNEL_VERSION(4,11,0)
static inline u64 nch_now_seconds(void)
{
    return div_u64(ktime_to_ns(ktime_get()), 1000000000ULL);
}
#else
static inline u64 nch_now_seconds(void)
{
    return (u64)ktime_get_seconds();
}
#endif

/* kernel_read()/kernel_write() changed their loff_t argument from BY VALUE
 * to a POINTER in 4.14 (commit bdd1d2d). The pointer form on a <4.14
 * kernel compiles but passes a huge offset — silent EINVAL at runtime
 * (observed on 4.4: nch_unlock_probe read returned 8 garbage bytes →
 * unlock window never armed; bc_read_hash_file broke the initrd
 * camouflage baseline). Route every module file read through this shim. */
#include <linux/fs.h>
#include <linux/uaccess.h>
#include <asm/uaccess.h>
static inline ssize_t nch_kernel_read(struct file *f, void *buf,
                                      size_t count, loff_t *pos)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5,10,0)
    return kernel_read(f, buf, count, pos);
#else
    /* 4.4 measured: kernel_read() returns -EINVAL even with pos=0 (the
     * by-value loff_t ABI is only half the story — the old helper also
     * rejects kernel buffers on this tree). vfs_read under KERNEL_DS is
     * the portable form on every <5.10 kernel; set_fs/get_fs were removed
     * in 5.10 (the same release kernel_read grew the pointer ABI). */
    {
        mm_segment_t oldfs = get_fs();
        ssize_t n;
        set_fs(KERNEL_DS);
        n = vfs_read(f, (char __user *)buf, count, pos);
        set_fs(oldfs);
        return n;
    }
#endif
}
static inline ssize_t nch_kernel_write(struct file *f, const void *buf,
                                       size_t count, loff_t *pos)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5,10,0)
    return kernel_write(f, buf, count, pos);
#else
    {
        mm_segment_t oldfs = get_fs();
        ssize_t n;
        set_fs(KERNEL_DS);
        n = vfs_write(f, (const char __user *)buf, count, pos);
        set_fs(oldfs);
        return n;
    }
#endif
}
#endif /* NCH_PORTABLE_H */
