#ifndef BOOT_CAMOUFLAGE_H
#define BOOT_CAMOUFLAGE_H

int  boot_camouflage_init(void);
void boot_camouflage_exit(void);
bool bc_is_initrd_dentry(struct dentry *dentry);
void bc_try_hash_subst(int fd, const char __user *ubuf, size_t count);

#endif
