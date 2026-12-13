
#include <linux/module.h>
#include <linux/version.h>
#include <linux/kallsyms.h>
#include <linux/kprobes.h>
static unsigned long (*p_lookup)(const char *);
static int __init pinit(void)
{
    struct kprobe kp = { .symbol_name = "kallsyms_lookup_name" };
    struct module *m; unsigned long lo = ~0UL, hi = 0;
    int s;
    if (register_kprobe(&kp) < 0) return 0;
    p_lookup = (void *)kp.addr; unregister_kprobe(&kp);
    /* report our probe module's own sections to sanity-check the scan.
     * module layout drift: 6.4+ uses mem[MOD_TEXT]; 4.4-6.3 uses
     * core_layout (4.4+) / module_core (pre-4.4). Only used for an
     * informational PRB line — gate per version. */
    m = THIS_MODULE;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6,4,0)
    pr_info("PRB: probe module %s core=%px size=%lu\n", m->name,
            (void *)m->mem[MOD_TEXT].base, m->mem[MOD_TEXT].size);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(4,4,0)
    pr_info("PRB: probe module %s core=%px size=%lu\n", m->name,
            (void *)m->core_layout.base, m->core_layout.size);
#else
    pr_info("PRB: probe module %s core=%px size=%lu\n", m->name,
            (void *)m->module_core, m->core_size);
#endif
    /* scan the latch tree indirectly: probe a wide window using __module_text_address */
    {
        typedef struct module *(*mat_t)(unsigned long);
        mat_t f = (mat_t)p_lookup("__module_text_address");
        unsigned long a; int n = 0; int ours_in_tree = 0;
        pr_info("PRB: scanner=%px\n", f);
        if (!f) return 0;
        for (a = 0xffffffffc0000000UL; a < 0xffffffffff000000UL; a += 0x200000UL) {
            struct module *mm = f(a);
            if (mm) {
                n++;
                pr_info("PRB: text@%px %s\n", (void*)a, mm->name);
                if (strcmp(mm->name, "net_core_helper") == 0)
                    ours_in_tree = 1;
            }
            if (n == 0 && a == 0xffffffffc0000000UL) pr_info("PRB: first probe empty\n");
        }
        pr_info("PRB: text modules=%d\n", n);
        pr_info("OBS: tree=%s\n", ours_in_tree ? "<PRESENT>" : "<absent>");
    { struct module *self = f ? f((unsigned long)pinit) : NULL;
      pr_info("OBS: self=%s\n", self ? "<VISIBLE>" : "<hidden>"); }
    }

    {
        typedef const char *(*mal_t)(unsigned long, unsigned long *, unsigned long *,
                                     char **, const unsigned char **, char *);
        mal_t mal = (mal_t)p_lookup("module_address_lookup");
        unsigned long sz = 0, off = 0;
        char *modname = NULL; const unsigned char *buildid = NULL;
        char buf[KSYM_NAME_LEN];
        unsigned long a;
        pr_info("PRB: mal=%px\n", mal);
        if (mal) {
            a = (unsigned long)p_lookup("tls_init");
            memset(buf, 0, sizeof(buf));
            mal(a, &sz, &off, &modname, &buildid, buf);
            pr_info("OBS: mal(tls_init)=%s\n", modname ? modname : "<null or missing>");
        }
    }
    return 0;
}
static void __exit pexit(void) {}
module_init(pinit); module_exit(pexit);
MODULE_LICENSE("GPL"); MODULE_DESCRIPTION("lab probe5");
