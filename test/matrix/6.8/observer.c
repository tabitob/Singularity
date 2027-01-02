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
#include <linux/pid.h>
#include <linux/stddef.h>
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

static int probe_read_test;
module_param(probe_read_test, int, 0);
MODULE_PARM_DESC(probe_read_test,
                 "exercise bpf_probe_read_kernel/_str against a hidden task");

static int probe_hidden_pid;
module_param(probe_hidden_pid, int, 0);
MODULE_PARM_DESC(probe_hidden_pid,
                 "hidden task PID for the probe-read redaction test");

static void *obs_mod_v;
static void *obs_mod_cross_v;
static void *obs_part_v;
static unsigned long obs_part_off;
static void *obs_intact_v;
static void *obs_intact_cross_v;

static ssize_t obs_write_len_at(struct file *f, const void *buf, size_t len,
                                loff_t pos)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)
    return kernel_write(f, buf, len, &pos);
#else
    {
        mm_segment_t oldfs = get_fs();
        ssize_t ret;
        set_fs(KERNEL_DS);
        ret = vfs_write(f, (const char __user *)buf, len, &pos);
        set_fs(oldfs);
        return ret;
    }
#endif
}

static ssize_t obs_write64_at(struct file *f, const void *buf, loff_t pos)
{
    return obs_write_len_at(f, buf, 64, pos);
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

#define OBS_MAX_CAND 16
struct obs_cand {
    unsigned char *page;
    unsigned long off;
    unsigned long lo;
    unsigned long hi;
    unsigned char copy[PAGE_SIZE];
};
static struct obs_cand obs_cands[OBS_MAX_CAND];
static int obs_cand_nr;
static unsigned char *obs_full_page;

struct obs_conc_arg {
    void *src;
    char *dst;
    int iters;
};
static char obs_conc_out[2][PAGE_SIZE];
static char obs_conc_exp[2][PAGE_SIZE];
static atomic_t obs_conc_go = ATOMIC_INIT(0);
static atomic_t obs_conc_started = ATOMIC_INIT(0);
static atomic_t obs_conc_done = ATOMIC_INIT(0);

static int obs_conc_thread(void *data)
{
    struct obs_conc_arg *a = data;
    int i;

    atomic_inc(&obs_conc_started);
    while (!atomic_read(&obs_conc_go)) {
        if (kthread_should_stop())
            return 0;
        msleep(1);
    }
    for (i = 0; i < a->iters; i++)
        obs_lime_copy_page(a->dst, a->src);
    atomic_inc(&obs_conc_done);
    /* Keep the task alive until kthread_stop() releases it: returning here
     * lets the kthread task_struct be freed before kthread_stop(), which
     * then does get_task_struct() on a freed task (refcount warning/UAF
     * followed by slab freelist corruption). */
    while (!kthread_should_stop())
        msleep(1);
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
    obs_full_page = NULL;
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
            if (!partial_nonzero) {
                /* A task_struct page registered as a full range [0,PAGE_SIZE)
                 * is redacted to all zeros. Keep one as a concurrency
                 * partner: pairing it with a partial page makes a shared
                 * scratch-page race observable even when every task_struct
                 * is page-aligned (only the last page is partial). */
                if (lo == 0 && hi == PAGE_SIZE && !obs_full_page)
                    obs_full_page = direct;
                continue;
            }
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
    if (obs_full_page && obs_cand_nr < OBS_MAX_CAND) {
        struct obs_cand *c = &obs_cands[obs_cand_nr];

        c->page = obs_full_page;
        c->off = 0;
        c->lo = 0;
        c->hi = PAGE_SIZE;
        memset(c->copy, 0, PAGE_SIZE);
        obs_cand_nr++;
    }
    pr_info("OBS: lime_partial found=%d off=%lu cands=%d\n",
            found, obs_part_off, obs_cand_nr);
}

static int obs_range_equal(const char *x, const char *y,
                           const struct obs_cand *c)
{
    unsigned long k;

    for (k = c->lo; k < c->hi; k++)
        if (x[k] != y[k])
            return 0;
    return 1;
}

static void obs_lime_conc_test(void)
{
    int a = -1, b = -1, i, j;
    struct task_struct *t0, *t1;
    struct obs_conc_arg arg0, arg1;
    int matchA = 0, matchB = 0;

    if (!lime_conc)
        return;
    /* Two kthreads concurrently copy two different partial pages through the
     * LiME read hook. Pick pages whose registered [lo,hi) ranges differ: if a
     * shared scratch page swaps them, one output shows non-zero data inside
     * its own zeroed range (or the other's range differs). Only bytes inside
     * the two registered ranges are compared; bytes outside may change in
     * live slab pages (freelist, unrelated objects). */
    for (i = 0; i < obs_cand_nr && a < 0; i++) {
        for (j = 0; j < obs_cand_nr; j++) {
            unsigned long k;
            int detect = 0;
            if (i == j)
                continue;
            if (obs_cands[i].lo == obs_cands[j].lo &&
                obs_cands[i].hi == obs_cands[j].hi)
                continue;
            for (k = obs_cands[i].lo; k < obs_cands[i].hi; k++) {
                if (k >= obs_cands[j].lo && k < obs_cands[j].hi)
                    continue;
                if (obs_cands[j].copy[k]) {
                    detect = 1;
                    break;
                }
            }
            if (!detect) {
                for (k = obs_cands[j].lo; k < obs_cands[j].hi; k++) {
                    if (k >= obs_cands[i].lo && k < obs_cands[i].hi)
                        continue;
                    if (obs_cands[i].copy[k]) {
                        detect = 1;
                        break;
                    }
                }
            }
            if (detect) {
                a = i;
                b = j;
                break;
            }
        }
    }
    if (a < 0 || b < 0) {
        pr_info("OBS: lime_conc pair=0 cands=%d\n", obs_cand_nr);
        return;
    }
    atomic_set(&obs_conc_go, 0);
    atomic_set(&obs_conc_started, 0);
    atomic_set(&obs_conc_done, 0);
    memset(obs_conc_out, 0, sizeof(obs_conc_out));
    obs_lime_copy_page(obs_conc_exp[0], obs_cands[a].page);
    obs_lime_copy_page(obs_conc_exp[1], obs_cands[b].page);
    arg0.src = obs_cands[a].page;
    arg0.dst = obs_conc_out[0];
    arg0.iters = 500;
    arg1.src = obs_cands[b].page;
    arg1.dst = obs_conc_out[1];
    arg1.iters = 500;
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
    while (atomic_read(&obs_conc_done) < 2)
        msleep(1);
    kthread_stop(t0);
    kthread_stop(t1);
    matchA = obs_range_equal(obs_conc_out[0], obs_conc_exp[0],
                             &obs_cands[a]);
    matchB = obs_range_equal(obs_conc_out[1], obs_conc_exp[1],
                             &obs_cands[b]);
    {
        int sameAB = obs_range_equal(obs_conc_out[0], obs_conc_exp[1],
                                     &obs_cands[a]);
        int sameBA = obs_range_equal(obs_conc_out[1], obs_conc_exp[0],
                                     &obs_cands[b]);
        int directA = memcmp(obs_conc_out[0], obs_cands[a].page,
                             PAGE_SIZE) == 0;
        int directB = memcmp(obs_conc_out[1], obs_cands[b].page,
                             PAGE_SIZE) == 0;
        int diffA = -1, diffB = -1;
        unsigned long k;
        for (k = 0; k < PAGE_SIZE; k++) {
            if (obs_conc_out[0][k] != obs_conc_exp[0][k]) {
                diffA = (int)k;
                break;
            }
        }
        for (k = 0; k < PAGE_SIZE; k++) {
            if (obs_conc_out[1][k] != obs_conc_exp[1][k]) {
                diffB = (int)k;
                break;
            }
        }
        pr_info("OBS: lime_conc pair=1 a=%d b=%d matchA=%d matchB=%d sameAB=%d sameBA=%d directA=%d directB=%d diffA=%d diffB=%d loA=%lu hiA=%lu loB=%lu hiB=%lu offA=%lu offB=%lu\n",
                a, b, matchA, matchB, sameAB, sameBA, directA, directB,
                diffA, diffB, obs_cands[a].lo, obs_cands[a].hi,
                obs_cands[b].lo, obs_cands[b].hi,
                obs_cands[a].off, obs_cands[b].off);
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
                bool allzero = true, src_nz = false;
                /* The source page can be concurrently zeroed/reused between
                 * the snapshot and the copy; that is not redaction. Re-check
                 * the source's first bytes now: only count a zeroed copy
                 * when the source is still non-zero. */
                for (i = 0; i < (int)sizeof(tmp); i++) {
                    if (((unsigned char *)v)[i]) {
                        src_nz = true;
                        break;
                    }
                }
                if (!src_nz)
                    continue;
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
                    if (!obs_mod_cross_v && pfn + 1 <= endpfn &&
                        pfn_valid(pfn + 1) &&
                        page_address(pfn_to_page(pfn + 1)))
                        obs_mod_cross_v = v;
                }
            } else if (memcmp(tmp, vpage, sizeof(tmp)) == 0) {
                intact++;
                if (!obs_intact_v)
                    obs_intact_v = v;
                if (!obs_intact_cross_v && pfn + 1 <= endpfn &&
                    pfn_valid(pfn + 1) &&
                    page_address(pfn_to_page(pfn + 1)))
                    obs_intact_cross_v = v;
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
    /* Cross-page write-sink fixture: a module page followed by a valid page.
     * The target redactor must produce a contiguous buffer with the module
     * page zeroed; the old one-page-only path returned NULL and leaked it. */
    if (obs_mod_cross_v) {
        struct file *f = filp_open("/tmp/.obs_lime_wx",
                                   O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (!IS_ERR(f)) {
            obs_write_len_at(f, obs_mod_cross_v, PAGE_SIZE + 64, 0);
            filp_close(f, NULL);
        }
    }
    if (obs_intact_cross_v) {
        struct file *f = filp_open("/tmp/.obs_lime_wxc",
                                   O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (!IS_ERR(f)) {
            obs_write_len_at(f, obs_intact_cross_v, PAGE_SIZE + 64, 0);
            filp_close(f, NULL);
        }
    }
    /* Control: an unrelated module's own text must NOT be redacted, and
     * its return address must not be mistaken for a self-write. */
    obs_lime_write_test((void *)obs_lime_scan, "/tmp/.obs_lime_wt");
    if (!obs_mod_v && obs_intact_v)
        obs_lime_send_test(obs_intact_v);
    pr_info("OBS: lime_write part=%d ctl=%d\n",
            obs_part_v ? 1 : 0, obs_intact_v ? 1 : 0);
}

/* Direct-call test for the BPF probe-read helper hooks.  A tracing BPF
 * program would normally call these helpers; resolving the helper functions
 * through kallsyms and calling them here exercises the same ftrace hooks
 * without requiring bpftool/libbpf in the guest. */
static void obs_bpf_probe_read_test(void)
{
    typedef u64 (*probe_read_fn)(void *, u32, const void *);
    probe_read_fn fn = NULL, fn_str = NULL;
    struct task_struct *hidden = NULL, *control = NULL;
    char hbuf[16], cbuf[16], hsbuf[16], csbuf[16];
    unsigned long off = offsetof(struct task_struct, comm);
    u64 hr, cr, hsr, csr;
    long hrc, crc, hsrc, csrc;
    int i, hnz = 0, cnz = 0, hsnz = 0, csnz = 0;

    fn = (probe_read_fn)p_lookup("bpf_probe_read_kernel");
    if (!fn)
        fn = (probe_read_fn)p_lookup("bpf_probe_read");
    fn_str = (probe_read_fn)p_lookup("bpf_probe_read_kernel_str");
    if (!fn_str)
        fn_str = (probe_read_fn)p_lookup("bpf_probe_read_str");

    if (!fn || !fn_str || probe_hidden_pid <= 0) {
        pr_info("OBS: bpf_read unsupported fn=%d str=%d pid=%d\n",
                !!fn, !!fn_str, probe_hidden_pid);
        return;
    }

    rcu_read_lock();
    {
        struct pid *hp = find_vpid(probe_hidden_pid);
        struct pid *cp = find_vpid(1);

        hidden  = hp ? pid_task(hp, PIDTYPE_PID) : NULL;
        control = cp ? pid_task(cp, PIDTYPE_PID) : NULL;
    }
    if (!hidden || !control) {
        rcu_read_unlock();
        pr_info("OBS: bpf_read no_task hidden=%d control=%d\n",
                !!hidden, !!control);
        return;
    }

    memset(hbuf, 0xAA, sizeof(hbuf));
    memset(cbuf, 0, sizeof(cbuf));
    memset(hsbuf, 0xAA, sizeof(hsbuf));
    memset(csbuf, 0, sizeof(csbuf));

    hr  = fn(hbuf, sizeof(hbuf),
             (const void *)((unsigned long)hidden + off));
    cr  = fn(cbuf, sizeof(cbuf),
             (const void *)((unsigned long)control + off));
    hsr = fn_str(hsbuf, sizeof(hsbuf),
                 (const void *)((unsigned long)hidden + off));
    csr = fn_str(csbuf, sizeof(csbuf),
                 (const void *)((unsigned long)control + off));
    rcu_read_unlock();

    hrc = (long)hr; crc = (long)cr;
    hsrc = (long)hsr; csrc = (long)csr;
    for (i = 0; i < (int)sizeof(hbuf); i++) {
        if (hbuf[i]) hnz++;
        if (cbuf[i]) cnz++;
        if (hsbuf[i]) hsnz++;
        if (csbuf[i]) csnz++;
    }

    pr_info("OBS: bpf_read hidden_rc=%ld hidden_zero=%d ctl_rc=%ld ctl_nonzero=%d str_hidden_rc=%ld str_hidden_zero=%d str_ctl_rc=%ld str_ctl_nonzero=%d\n",
            hrc, hnz == 0, crc, cnz,
            hsrc, hsnz == 0, csrc, csnz);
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
    if (probe_read_test)
        obs_bpf_probe_read_test();
    if (lime_scan)
        obs_lime_scan();
    return 0;
}

static void __exit pexit(void) {}

module_init(pinit);
module_exit(pexit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("lab probe5");
