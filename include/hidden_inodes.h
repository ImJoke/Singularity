#ifndef HIDDEN_INODES_H
#define HIDDEN_INODES_H
#include <linux/types.h>
#include <linux/statfs.h>
#include <linux/kernel.h>
#include <linux/fs.h>
/* Per-superblock count of live inodes whose names the hiding layers
 * suppress. statfs/fstatfs subtract it from f_ffree so `df -i` does not
 * show a delta when a hidden file is created or removed.
 *
 * Accounting is exact only for hidden-named entries: the count is bumped
 * when a create of a hidden name succeeds and dropped when its unlink
 * succeeds. Files that were already on disk when the module armed are
 * counted at init by a bounded scan of the persistence directories. */
void nch_hidden_ino_add(struct inode *inode);
void nch_hidden_ino_del(struct inode *inode);
/* Resolve a user path and add/drop its inode's superblock counter. No-op
 * when the path does not resolve. */
void nch_ino_add_path(int dfd, const char __user *pathname);
void nch_ino_del_path(int dfd, const char __user *pathname);
/* Resolve BEFORE a destructive op (unlink needs the inode to still exist),
 * then drop the counter after it succeeds. */
struct super_block *nch_sb_of_path(int dfd, const char __user *pathname);
void nch_hidden_ino_del_sb(struct super_block *sb);
int  nch_hidden_ino_init(void);
void nch_hidden_ino_exit(void);
/* True when the inode's superblock has at least one hidden inode. */
bool nch_sb_has_hidden(struct super_block *sb);
/* Subtract the hidden count from f_ffree of a kernel statfs buffer. */
void nch_statfs_adjust(struct kstatfs *buf, struct super_block *sb);
#endif
