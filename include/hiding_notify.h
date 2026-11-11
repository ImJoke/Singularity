#ifndef HIDING_NOTIFY_H
#define HIDING_NOTIFY_H

#include <linux/version.h>

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5,9,0)
int hiding_notify_init(void);
void hiding_notify_exit(void);
#else
/* fsnotify() signature changed in 5.9 (file_name became struct qstr *).
 * On older kernels the hook is unavailable — inotify/fanotify events for
 * hidden files will fire.  Accepted limitation for 3.10/4.4/5.4 cells. */
static inline int hiding_notify_init(void) { return 0; }
static inline void hiding_notify_exit(void) {}
#endif

#endif
