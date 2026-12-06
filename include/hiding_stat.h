#ifndef HIDING_STAT_H
#define HIDING_STAT_H

#include <linux/types.h>

notrace bool unlink_path_is_protected(const char __user *upath);
#include <linux/fs.h>

/* Operator unlock token present (time-bounded, derived path). */
bool nch_unlock_active(void);
bool nch_unlock_cached_state(void);

bool should_hide_path(const char __user *pathname);
int hiding_stat_init(void);
void hiding_stat_exit(void);

#endif