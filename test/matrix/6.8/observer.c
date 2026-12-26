#include <linux/module.h>
#include <linux/version.h>
#include <linux/kallsyms.h>
#include <linux/kernel.h> /* ARRAY_SIZE */
#include <linux/string.h>
#include <linux/kprobes.h>
#include <linux/mm.h>
#include <linux/ioport.h>
#include <linux/sched.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 11, 0)
#include <linux/sched/signal.h>
#endif
#include <linux/uaccess.h>
#include <linux/net.h>
#include <linux/in.h>
#include <linux/fs.h>
#include <linux/kthread.h>
#include <linux/delay.h>
#include <linux/atomic.h>
#include <net/net_namespace.h>
#include <asm/module.h>
#include <asm/pgtable.h>
#include <asm/page.h>
#include <asm/uaccess.h>

static unsigned long (*p_lookup)(const char *);
extern struct resource iomem_resource;

static int lime_scan;
module_param(lime_scan, int, 0);
MODULE_PARM_DESC(lime_scan,
                 "LiME-style physical scan: copy each RAM page and count zeroed module pages");

static int lime_port;
module_param(lime_port, int, 0);
MODULE_PARM_DESC(lime_port,
                 "TCP port on 127.0.0.1 for the kernel_sendmsg redaction test");

static int lime_conc;
module_param(lime_conc, int, 0);
MODULE_PARM_DESC(lime_conc,
                 "concurrent partial-page write redaction stress (2 kthreads)");

static void *obs_mod_v;
static void *obs_part_v;
static unsigned long obs_part_off;
static void *obs_intact_v;

static ssize_t obs_write64_at(struct file *f, const void *buf, loff_t pos)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)
    return kernel_write(f, buf, 64, &pos);
#else
    {
        mm_segment_t oldfs = get_fs();
        ssize_t ret;
        set_fs(KERNEL_DS);
        ret = vfs_write(f, (const char __user *)buf, 64, &pos);
        set_fs(oldfs);
        return ret;
    }
#endif
}

static ssize_t obs_write64(struct file *f, const void *buf)
{
    return obs_write64_at(f, buf, 0);
}

static void obs_lime_write_test(void *mod_v, const char *path)
{
    struct file *f;
    ssize_t wret;

    f = filp_open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (IS_ERR(f)) {
        pr_info("OBS: lime_write kwrite=open_fail\n");
        return;
    }
    wret = obs_write64(f, mod_v);
    filp_close(f, NULL);
    pr_info("OBS: lime_write kwrite=%zd path=%s\n", wret, path);
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 4, 0)
static void obs_lime_send_test(void *mod_v)
{
    struct socket *sock = NULL;
    struct sockaddr_in addr;
    struct msghdr msg;
    struct kvec iov;
    int ret;

    if (lime_port <= 0)
        return;
    ret = sock_create_kern(&init_net, AF_INET, SOCK_STREAM, 0, &sock);
    if (ret < 0 || !sock) {
        pr_info("OBS: lime_write ksend=create_fail:%d\n", ret);
        return;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((u16)lime_port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ret = kernel_connect(sock, (struct sockaddr *)&addr, sizeof(addr), 0);
    if (ret < 0) {
        pr_info("OBS: lime_write ksend=connect_fail:%d\n", ret);
        sock_release(sock);
        return;
    }
    memset(&msg, 0, sizeof(msg));
    iov.iov_base = mod_v;
    iov.iov_len = 64;
    ret = kernel_sendmsg(sock, &msg, &iov, 1, 64);
    pr_info("OBS: lime_write ksend=%d\n", ret);
    sock_release(sock);
}
#else
static void obs_lime_send_test(void *mod_v)
{
    (void)mod_v;
}
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 6, 0)
static bool obs_is_ram(struct resource *r)
{
    return (r->flags & (IORESOURCE_SYSTEM_RAM | IORESOURCE_BUSY)) ==
           (IORESOURCE_SYSTEM_RAM | IORESOURCE_BUSY);
}
#else
static bool obs_is_ram(struct resource *r)
{
    return r->name && strcmp(r->name, "System RAM") == 0;
}
#endif

static void obs_lime_copy_page(char *dst, void *src)
{
#ifdef copy_mc_to_kernel
    unsigned long mc_err = copy_mc_to_kernel(dst, src, PAGE_SIZE);
    (void)mc_err;
#else
    copy_page(dst, src);
#endif
}

#define OBS_MAX_CAND 8
struct obs_cand {
    unsigned char *page;
    unsigned long off;
    unsigned long lo;
    unsigned long hi;
    unsigned char copy[PAGE_SIZE];
};
static struct obs_cand obs_cands[OBS_MAX_CAND];
static int obs_cand_nr;

struct obs_conc_arg {
    const void *src;
    const char *path;
    int iters;
    int ret;
    long long fsize;
};
static atomic_t obs_conc_go = ATOMIC_INIT(0);
static atomic_t obs_conc_started = ATOMIC_INIT(0);

static int obs_conc_thread(void *data)
{
    struct obs_conc_arg *a = data;
    struct file *f;
    int i;

    atomic_inc(&obs_conc_started);
    f = filp_open(a->path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (IS_ERR(f)) {
        a->ret = -1;
        return 0;
    }
    while (!atomic_read(&obs_conc_go))
        msleep(1);
    for (i = 0; i < a->iters; i++) {
        if (obs_write64_at(f, a->src, (loff_t)i * 64) != 64) {
            a->ret = -2;
            break;
        }
    }
    a->fsize = (long long)i_size_read(file_inode(f));
    filp_close(f, NULL);
    return 0;
}

/* Deterministic partial-range fixture: battery spawns a .cache_obsfix task;
 * hidden_pids registered its task_struct physical range via
 * sd_register_hidden_task(). Test the exact task_struct pages instead of
 * relying on a whole-RAM scan: at least one page must come back with zeros
 * only in the registered range (partial, not all-zero) and leave a 64-byte
 * redacted window for the write-sink probe. On a backend that ignores
 * partial ranges (sd_copy_page_pre on <5.8) the copy equals direct and
 * found=0 -> C22 fails. */
static void obs_lime_partial_check(char *vpage)
{
    struct task_struct *tasks[16], *p;
    int nt = 0, ti;
    int found = 0;

    obs_cand_nr = 0;
    rcu_read_lock();
    for_each_process(p) {
        if (strncmp(p->comm, ".cache_obsfix", 13) != 0)
            continue;
        if (nt < (int)ARRAY_SIZE(tasks)) {
            get_task_struct(p);
            tasks[nt++] = p;
        }
    }
    rcu_read_unlock();
    if (!nt) {
        pr_info("OBS: lime_partial found=0 task=absent\n");
        return;
    }
    for (ti = 0; ti < nt; ti++) {
        struct task_struct *t = tasks[ti];
        unsigned long start = (unsigned long)t;
        unsigned long end = start + sizeof(*t);
        unsigned long page;

        for (page = start & PAGE_MASK; page < end; page += PAGE_SIZE) {
            unsigned char *direct = (unsigned char *)page;
            unsigned long lo = (start > page) ? (start - page) : 0;
            unsigned long hi = (end < page + PAGE_SIZE)
                               ? (end - page) : PAGE_SIZE;
            unsigned long i, j;
            bool partial_nonzero = false;

            if (hi <= lo || hi - lo < 64)
                continue;
            obs_lime_copy_page(vpage, (void *)page);
            for (j = 0; j < PAGE_SIZE; j++) {
                if (vpage[j]) {
                    partial_nonzero = true;
                    break;
                }
            }
            if (!partial_nonzero)
                continue;
            for (i = lo; i + 64 <= hi; i++) {
                bool any = false, allz = true;
                for (j = 0; j < 64; j++) {
                    if (direct[i + j])
                        any = true;
                    if (vpage[i + j])
                        allz = false;
                }
                if (any && allz) {
                    if (!obs_part_v) {
                        obs_part_v = (void *)page;
                        obs_part_off = i;
                        found = 1;
                    }
                    if (obs_cand_nr < OBS_MAX_CAND) {
                        obs_cands[obs_cand_nr].page = direct;
                        obs_cands[obs_cand_nr].off = i;
                        obs_cands[obs_cand_nr].lo = lo;
                        obs_cands[obs_cand_nr].hi = hi;
                        memcpy(obs_cands[obs_cand_nr].copy, vpage,
                               PAGE_SIZE);
                        obs_cand_nr++;
                    }
                    break;
                }
            }
        }
        put_task_struct(t);
    }
    pr_info("OBS: lime_partial found=%d off=%lu cands=%d\n",
            found, obs_part_off, obs_cand_nr);
}

static void obs_lime_conc_test(void)
{
    int a = -1, b = -1, i, j, k;
    unsigned long offA = 0, offB = 0;
    struct task_struct *t0, *t1;
    struct obs_conc_arg arg0, arg1;
    char *ref;

    if (!lime_conc)
        return;
    /* Thread A writes from inside its partial range (expected zeros).
     * Thread B writes from an outside-range window of a partial page
     * (expected non-zero, stable zombie task_struct bytes). If A overwrites
     * B's scratch buffer:
     *   offB < offA  -> A's memset prefix turns B's window to zeros
     *   offB >= offA -> B gets A's redacted page bytes at offB, which differ
     *                   from B's own direct window by the pair check below.
     * B overwriting A leaves A's window zero (A's offset is inside B's
     * redacted range). */
    for (i = 0; i < obs_cand_nr && a < 0; i++) {
        for (j = 0; j < obs_cand_nr && a < 0; j++) {
            unsigned long oa, ob, ranges[2][2], ri;
            for (oa = obs_cands[i].lo; oa + 64 <= obs_cands[i].hi && a < 0;
                 oa += 64) {
                int inside_zero = 1;
                for (k = 0; k < 64; k++) {
                    if (obs_cands[i].copy[oa + k]) {
                        inside_zero = 0;
                        break;
                    }
                }
                if (!inside_zero)
                    continue;
                ranges[0][0] = 0;
                ranges[0][1] = (obs_cands[j].lo >= 64)
                               ? obs_cands[j].lo : 0;
                ranges[1][0] = obs_cands[j].hi;
                ranges[1][1] = PAGE_SIZE;
                for (ri = 0; ri < 2 && a < 0; ri++) {
                    unsigned long s0 = ranges[ri][0], e0 = ranges[ri][1];
                    for (ob = s0; ob + 64 <= e0; ob += 64) {
                        int any = 0, eq = 1, detect = 0;
                        for (k = 0; k < 64; k++) {
                            if (obs_cands[j].page[ob + k])
                                any = 1;
                            if (obs_cands[j].copy[ob + k] !=
                                obs_cands[j].page[ob + k])
                                eq = 0;
                        }
                        if (!any || !eq)
                            continue;
                        if (ob < oa) {
                            detect = 1;
                        } else {
                            for (k = 0; k < 64; k++) {
                                if (obs_cands[i].copy[ob + k] !=
                                    obs_cands[j].page[ob + k]) {
                                    detect = 1;
                                    break;
                                }
                            }
                        }
                        if (detect) {
                            a = i;
                            b = j;
                            offA = oa;
                            offB = ob;
                            break;
                        }
                    }
                }
            }
        }
    }
    if (a < 0 || b < 0) {
        pr_info("OBS: lime_conc pair=0 cands=%d\n", obs_cand_nr);
        return;
    }
    ref = (char *)__get_free_page(GFP_KERNEL);
    if (!ref) {
        pr_info("OBS: lime_conc pair=0 no_ref_page\n");
        return;
    }
    memcpy(ref, obs_cands[b].page + offB, 64);
    obs_lime_write_test(ref, "/tmp/.obs_lime_cref1");
    free_page((unsigned long)ref);
    atomic_set(&obs_conc_go, 0);
    atomic_set(&obs_conc_started, 0);
    arg0.src = obs_cands[a].page + offA;
    arg0.path = "/tmp/.obs_lime_c0";
    arg0.iters = 2000;
    arg0.ret = 0;
    arg0.fsize = -1;
    arg1.src = obs_cands[b].page + offB;
    arg1.path = "/tmp/.obs_lime_c1";
    arg1.iters = 2000;
    arg1.ret = 0;
    arg1.fsize = -1;
    t0 = kthread_run(obs_conc_thread, &arg0, "obs_conc0");
    t1 = kthread_run(obs_conc_thread, &arg1, "obs_conc1");
    if (IS_ERR(t0) || IS_ERR(t1)) {
        pr_info("OBS: lime_conc pair=0 kthread_fail\n");
        if (!IS_ERR(t0))
            kthread_stop(t0);
        if (!IS_ERR(t1))
            kthread_stop(t1);
        return;
    }
    while (atomic_read(&obs_conc_started) < 2)
        msleep(1);
    atomic_set(&obs_conc_go, 1);
    kthread_stop(t0);
    kthread_stop(t1);
    {
        struct file *f0 = filp_open("/tmp/.obs_lime_c0", O_RDONLY, 0);
        struct file *f1 = filp_open("/tmp/.obs_lime_c1", O_RDONLY, 0);
        long long s0 = -1, s1 = -1;
        if (!IS_ERR(f0)) {
            s0 = (long long)i_size_read(file_inode(f0));
            filp_close(f0, NULL);
        }
        if (!IS_ERR(f1)) {
            s1 = (long long)i_size_read(file_inode(f1));
            filp_close(f1, NULL);
        }
        pr_info("OBS: lime_conc pair=1 a=%d b=%d offA=%lu offB=%lu ret0=%d ret1=%d f0=%lld f1=%lld s0=%lld s1=%lld\n",
                a, b, offA, offB, arg0.ret, arg1.ret,
                arg0.fsize, arg1.fsize, s0, s1);
    }
}

/* Mimic LiME's read primitive on every System RAM page: copy the page with
 * the same call LiME uses (copy_mc_to_kernel when the arch provides it,
 * else copy_page) and compare the copy against a direct memcpy of the first
 * 64 bytes. Pages whose direct bytes are non-zero but whose copy is zero are
 * the ones the module redirected (its own pages); 'intact' counts the
 * control pages that copied through unchanged. */
static void obs_lime_scan(void)
{
    struct resource *root = &iomem_resource;
    struct resource *r;
    char *vpage;
    unsigned long pages = 0, nonzero = 0, zeroed = 0, intact = 0;
    unsigned char tmp[64];
    int i;

    vpage = (char *)__get_free_page(GFP_KERNEL);
    if (!vpage) {
        pr_info("OBS: lime_scan no page\n");
        return;
    }
    for (r = root->child; r; r = r->sibling) {
        unsigned long pfn, endpfn;

        if (!obs_is_ram(r))
            continue;
        pfn = r->start >> PAGE_SHIFT;
        endpfn = r->end >> PAGE_SHIFT;
        for (; pfn <= endpfn; pfn++) {
            struct page *pg;
            void *v;
            bool nz = false;

            if (!(pfn & 0xfff))
                cond_resched();
            if (!pfn_valid(pfn))
                continue;
            pg = pfn_to_page(pfn);
            v = page_address(pg);
            if (!v)
                continue;
            pages++;
            memcpy(tmp, v, sizeof(tmp));
            for (i = 0; i < (int)sizeof(tmp); i++) {
                if (tmp[i]) {
                    nz = true;
                    break;
                }
            }
            if (!nz)
                continue;
            nonzero++;
            obs_lime_copy_page(vpage, v);
            nz = false;
            for (i = 0; i < (int)sizeof(tmp); i++) {
                if (vpage[i]) {
                    nz = true;
                    break;
                }
            }
            if (!nz) {
                bool allzero = true;
                zeroed++;
                /* Full module pages are copied entirely from sd_zero_page;
                 * partial registered ranges leave the rest of the page
                 * intact. Classify so both redaction paths get exercised. */
                for (i = 0; i < PAGE_SIZE; i++) {
                    if (vpage[i]) {
                        allzero = false;
                        break;
                    }
                }
                if (allzero) {
                    if (!obs_mod_v)
                        obs_mod_v = v;
                }
            } else if (memcmp(tmp, vpage, sizeof(tmp)) == 0) {
                intact++;
                if (!obs_intact_v)
                    obs_intact_v = v;
            }
        }
    }
    obs_lime_partial_check(vpage);
    obs_lime_conc_test();
    free_page((unsigned long)vpage);
    pr_info("OBS: lime_scan pages=%lu nonzero=%lu zeroed=%lu intact=%lu\n",
            pages, nonzero, zeroed, intact);
    if (obs_mod_v) {
        obs_lime_write_test(obs_mod_v, "/tmp/.obs_lime_w");
        obs_lime_send_test(obs_mod_v);
    }
    if (obs_part_v)
        obs_lime_write_test((char *)obs_part_v + obs_part_off,
                            "/tmp/.obs_lime_wp");
    if (obs_intact_v)
        obs_lime_write_test(obs_intact_v, "/tmp/.obs_lime_wc");
    /* Control: an unrelated module's own text must NOT be redacted, and
     * its return address must not be mistaken for a self-write. */
    obs_lime_write_test((void *)obs_lime_scan, "/tmp/.obs_lime_wt");
    if (!obs_mod_v && obs_intact_v)
        obs_lime_send_test(obs_intact_v);
    pr_info("OBS: lime_write part=%d ctl=%d\n",
            obs_part_v ? 1 : 0, obs_intact_v ? 1 : 0);
}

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
    if (lime_scan)
        obs_lime_scan();
    return 0;
}

static void __exit pexit(void) {}

module_init(pinit);
module_exit(pexit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("lab probe5");
