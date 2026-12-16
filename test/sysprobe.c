/* sysprobe.c — raw-ABI probes for the battery (built on the host, static).
 *
 *   sysprobe oldstat <path>     ia32 syscall 106 (int 0x80) -> rc (expect -2)
 *   sysprobe stat64 <path>      ia32 syscall 195 -> st_size decimal
 *   sysprobe fstat64 <path>     ia32 syscall 197 (fd from a native open)
 *   sysprobe getdents78 <dir>   x64 syscall 78  -> names, one per line
 *   sysprobe getdents64 <dir>   x64 syscall 217 -> names, one per line
 *
 * int 0x80 from a 64-bit process is routed to the ia32 compat handlers, so
 * the 32-bit stat/getdents paths can be exercised without a 32-bit libc.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static long i32(long nr, long a, long b, long c)
{
    long r;
    __asm__ volatile("int $0x80" : "=a"(r)
                     : "a"(nr), "b"(a), "c"(b), "d"(c) : "memory");
    /* int 0x80 returns the 32-bit EAX zero-extended into RAX: a -ENOENT
     * comes back as 4294967294, not -2. Sign-extend the low 32 bits so
     * callers can compare against errno values. */
    return (long)(int)r;
}

/* ia32 struct stat64 (96 bytes) — only st_size is read here. */
struct i32_stat64 {
    uint64_t st_dev;
    uint8_t  pad0[4];
    uint32_t __st_ino;
    uint32_t st_mode;
    uint32_t st_nlink;
    uint32_t st_uid;
    uint32_t st_gid;
    uint64_t st_rdev;
    uint8_t  pad3[4];
    int64_t  st_size;
} __attribute__((packed));

static void dump_dirents(int fd, int is64)
{
    char buf[8192];
    long n = syscall(is64 ? SYS_getdents64 : SYS_getdents, fd, buf, sizeof(buf));
    long off = 0;
    if (n < 0) {
        printf("ERR %ld\n", n);
        return;
    }
    while (off < n) {
        const char *name;
        unsigned short reclen;
        if (is64) {
            struct { uint64_t ino; int64_t off; unsigned short reclen;
                     unsigned char type; char name[]; }
                __attribute__((packed)) *d = (void *)(buf + off);
            reclen = d->reclen;
            name = d->name;
        } else {
            struct { unsigned long ino; unsigned long off;
                     unsigned short reclen; char name[]; } *d =
                (void *)(buf + off);
            reclen = d->reclen;
            name = d->name;
        }
        if (reclen == 0)
            break;
        printf("%s\n", name);
        off += reclen;
    }
}

/* int 0x80 truncates pointers to 32 bits: every buffer handed to the ia32
 * syscalls must live in the low 4 GB (static .bss of a non-PIE binary). */
static char i32_path[512];
static unsigned char i32_buf[256] __attribute__((aligned(8)));

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: %s oldstat|stat64|getdents78|getdents64 <arg>\n",
                argv[0]);
        return 2;
    }
    if (strcmp(argv[1], "oldstat") == 0) {
        long rc;
        snprintf(i32_path, sizeof(i32_path), "%s", argv[2]);
        rc = i32(106, (long)i32_path, (long)i32_buf, 0);
        printf("%ld\n", rc);
        return 0;
    }
    if (strcmp(argv[1], "stat64") == 0) {
        struct i32_stat64 *st = (void *)i32_buf;
        long rc;
        snprintf(i32_path, sizeof(i32_path), "%s", argv[2]);
        memset(i32_buf, 0, sizeof(i32_buf));
        rc = i32(195, (long)i32_path, (long)i32_buf, 0);
        if (rc < 0) {
            printf("ERR %ld\n", rc);
            return 0;
        }
        printf("%lld\n", (long long)st->st_size);
        return 0;
    }
    if (strcmp(argv[1], "fstat64") == 0) {
        /* ia32 fstat64 (nr 197): fd from a native open, 96-byte struct. */
        int fd = open(argv[2], O_RDONLY);
        struct i32_stat64 *st = (void *)i32_buf;
        long rc;
        if (fd < 0) {
            printf("ERR %d\n", -errno);
            return 0;
        }
        memset(i32_buf, 0, sizeof(i32_buf));
        rc = i32(197, fd, (long)i32_buf, 0);
        close(fd);
        if (rc < 0) {
            printf("ERR %ld\n", rc);
            return 0;
        }
        printf("%lld\n", (long long)st->st_size);
        return 0;
    }
    if (strcmp(argv[1], "getdents78") == 0 ||
        strcmp(argv[1], "getdents64") == 0) {
        int fd = open(argv[2], O_RDONLY | O_DIRECTORY);
        if (fd < 0) {
            printf("ERR %d\n", -errno);
            return 0;
        }
        dump_dirents(fd, strcmp(argv[1], "getdents64") == 0);
        close(fd);
        return 0;
    }
    return 2;
}
