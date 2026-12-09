#ifndef CLEAR_TAINT_DMESG_H
#define CLEAR_TAINT_DMESG_H
int clear_taint_dmesg_init(void);
void clear_taint_dmesg_exit(void);
/* Defined in modules/clear_taint_dmesg.c: whole-file secrets
 * (/proc/kcore, /proc/vmallocinfo), decided on the file's procfs superblock.
 * Also used by modules/hooks_write.c to deny a zero-copy SOURCE descriptor
 * (splice/sendfile/copy_file_range), which never enters a read syscall. */
struct file;
bool is_blocked_proc_file(struct file *file);
#endif
