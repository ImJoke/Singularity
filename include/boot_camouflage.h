#ifndef BOOT_CAMOUFLAGE_H
#define BOOT_CAMOUFLAGE_H

int  boot_camouflage_init(void);
void boot_camouflage_exit(void);
bool bc_is_initrd_dentry(struct dentry *dentry);

#endif
