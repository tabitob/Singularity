#include <linux/module.h>
#include <linux/version.h>
#include <linux/kallsyms.h>
#include <linux/kernel.h> /* ARRAY_SIZE */
#include <linux/string.h>
#include <linux/kprobes.h>
#include <asm/module.h>
#include <asm/pgtable.h>

static unsigned long (*p_lookup)(const char *);

/* A normal (non-__init) function in observer's core text: pinit is freed
 * after module init and would not resolve in module_address_lookup(). */
static noinline int observer_anchor(void)
{
    return 0;
}

static int __init pinit(void)
{
    struct kprobe kp = { .symbol_name = "kallsyms_lookup_name" };
    struct module *m;

    if (register_kprobe(&kp) < 0)
        return -ENOENT;
    p_lookup = (void *)kp.addr;
    unregister_kprobe(&kp);

    /* kallsyms ground truth for the kprobe-tier resolve fallbacks
     * (matrix 50555526578 cells 6+10: sys_prctl/sys_read/sys_recvmsg
     * resolve -ENOENT on 3.10/4.4 while sys_open resolves — dump the
     * raw lookups so the next triage does not guess). */
    {
        static const char *names[] = {
            "sys_prctl", "SyS_prctl", "__x64_sys_prctl",
            "sys_read", "SyS_read", "sys_recvmsg", "SyS_recvmsg",
            "sys_open", "SyS_open", "sys_openat", "SyS_openat",
            "sys_stat64", "SyS_stat64", "compat_sys_fstatat64",
            "SyS_compat_fstatat64", "sys_fstatat64",
            /* ia32 stat64 family spellings seen across 3.10/4.4 trees */
            "sys32_stat64", "sys32_lstat64", "sys32_fstatat64",
            "compat_sys_stat64", "SyS_compat_stat64",
            "sys_ia32_stat64", "ia32_sys_stat64", "sys_newstat",
            "compat_sys_newstat", "compat_sys_newfstatat",
        };
        size_t i;

        for (i = 0; i < ARRAY_SIZE(names); i++) {
            unsigned long a = p_lookup(names[i]);

            pr_info("OBS: kallsyms %s=%lx\n", names[i], a);
        }
    }

    /* report our probe module's own sections to sanity-check the scan.
     * module layout drift: 6.4+ uses mem[MOD_TEXT]; 4.5-6.3 uses
     * core_layout; <=4.4 uses module_core/core_size. Only used for an
     * informational PRB line — gate per version. */
    m = THIS_MODULE;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
    pr_info("PRB: probe module %s core=%p size=%lu\n", m->name,
            (void *)m->mem[MOD_TEXT].base,
            (unsigned long)m->mem[MOD_TEXT].size);
#elif defined(OBSERVER_HAVE_CORE_LAYOUT) || LINUX_VERSION_CODE >= KERNEL_VERSION(4, 5, 0)
    pr_info("PRB: probe module %s core=%p size=%lu\n", m->name,
            (void *)m->core_layout.base,
            (unsigned long)m->core_layout.size);
#else
    pr_info("PRB: probe module %s core=%p size=%lu\n", m->name,
            (void *)m->module_core, (unsigned long)m->core_size);
#endif

    /* Scan the kernel's module-address lookup over the real module region.
     * Probing each 4K page (not 2MB) is necessary: __module_text_address
     * answers only for an address inside a module's text, so a coarse stride
     * can miss the whole module and fake "absent". MODULES_VADDR/END cover
     * the pre-4.5 (0xffffffffa0000000) and post-4.5 (0xffffffffc0000000)
     * layouts instead of hardcoding one. On 3.10 this walks the module list
     * (no mod_tree), which is the only hiding contract there. */
#ifdef MODULES_VADDR
    {
        typedef struct module *(*mat_t)(unsigned long);
        mat_t f = (mat_t)p_lookup("__module_text_address");
        unsigned long a;
        int n = 0;
        int ours = 0;

        pr_info("PRB: scanner=%p range=%p-%p\n", f,
                (void *)MODULES_VADDR, (void *)MODULES_END);
        if (!f) {
            pr_info("OBS: tree=<unsupported>\n");
        } else {
            for (a = (unsigned long)MODULES_VADDR;
                 a < (unsigned long)MODULES_END; a += 0x1000UL) {
                struct module *mm = f(a);
                if (mm) {
                    if (n < 8)
                        pr_info("PRB: text@%p %s\n", (void *)a, mm->name);
                    n++;
                    if (strcmp(mm->name, "net_core_helper") == 0)
                        ours = 1;
                }
            }
            pr_info("PRB: text modules=%d\n", n);
            pr_info("OBS: tree=%s (modules=%d)\n",
                    ours ? "<PRESENT>" : "<absent>", n);
        }
    }
#else
    pr_info("OBS: tree=<unsupported>\n");
#endif

    /* selfdefense: an unrelated, live module must still resolve. The
     * observer itself is guaranteed loaded, unlike tls_init (optional on
     * kernels where tls is built in). */
    {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 14, 0)
        typedef const char *(*mal_t)(unsigned long, unsigned long *,
                                     unsigned long *, char **,
                                     const unsigned char **, char *);
#else
        typedef const char *(*mal_t)(unsigned long, unsigned long *,
                                     unsigned long *, char **, char *);
#endif
        mal_t mal = (mal_t)p_lookup("module_address_lookup");
        unsigned long sz = 0, off = 0;
        char *modname = NULL;
        char buf[KSYM_NAME_LEN];

        if (!mal) {
            pr_info("OBS: mal(self)=<unavailable>\n");
            pr_info("OBS: mal(tls_init)=<unavailable>\n");
        } else {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 14, 0)
            const unsigned char *buildid = NULL;
#endif
            unsigned long a;

            memset(buf, 0, sizeof(buf));
            mal((unsigned long)observer_anchor, &sz, &off, &modname,
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 14, 0)
                &buildid,
#endif
                buf);
            pr_info("OBS: mal(self)=%s\n",
                    modname ? modname : "<null or missing>");

            modname = NULL;
            sz = 0; off = 0;
            memset(buf, 0, sizeof(buf));
            a = (unsigned long)p_lookup("tls_init");
            mal(a, &sz, &off, &modname,
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 14, 0)
                &buildid,
#endif
                buf);
            pr_info("OBS: mal(tls_init)=%s\n",
                    modname ? modname : "<null or missing>");
        }
    }
    return 0;
}

static void __exit pexit(void) {}

module_init(pinit);
module_exit(pexit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("lab probe5");
