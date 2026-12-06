#ifndef BOOT_CAMOUFLAGE_H
#define BOOT_CAMOUFLAGE_H

int  boot_camouflage_init(void);
void boot_camouflage_exit(void);
bool bc_is_initrd_dentry(struct dentry *dentry);
void bc_try_hash_subst(int fd, const char __user *ubuf, size_t count);
void bc_reload_hash(void);
bool bc_stat_hit(u64 ino, u64 dev);
bool bc_statx_hit(u64 ino, u32 major, u32 minor);
void bc_stat_fix(struct stat *st);
void bc_statx_fix(struct statx *stx);
#if defined(CONFIG_X86_64) || defined(CONFIG_ARM64) || defined(CONFIG_RISCV)
void bc_stat_fix_compat(void *kcs);
#endif

#endif
