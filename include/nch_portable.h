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

/* ktime_get_seconds() is not in the 3.10 headers; the trigger cooldown only
 * needs a monotonic second counter, so derive one locally. */
#include <linux/ktime.h>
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

#endif /* NCH_PORTABLE_H */
