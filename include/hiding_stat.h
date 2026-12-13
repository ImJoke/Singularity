#ifndef HIDING_STAT_H
#define HIDING_STAT_H

#include <linux/types.h>

notrace bool unlink_path_is_protected(const char __user *upath);
#include <linux/fs.h>

/* Operator unlock token present (time-bounded, derived path). */
bool nch_unlock_active(void);
bool nch_unlock_cached_state(void);

bool should_hide_path(const char __user *pathname);
bool should_hide_path_at(int dfd, const char __user *pathname);
notrace bool should_hide_path_kern(const char *kpath);
notrace void nch_unlink_bypass_enter(void);
notrace void nch_unlink_bypass_leave(void);
bool nch_canon_path(int dfd, const char __user *upath, char *buf, size_t bufsz);
/* Defined in modules/open.c: whole-file secrets (/proc/kcore, /proc/vmallocinfo). */
bool is_blocked_proc_path(const char __user *pathname);
bool unlink_path_is_protected_at(int dfd, const char __user *upath);
int hiding_stat_init(void);
void hiding_stat_exit(void);

#endif