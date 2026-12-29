#ifndef HIDING_TCP_H
#define HIDING_TCP_H

int hiding_tcp_init(void);
void hiding_tcp_exit(void);
notrace long tcp_hiding_filter_netlink(int protocol, unsigned char *buf, long len);
notrace bool nch_filter_dbus_msg(unsigned char *kbuf, long len);
notrace int nch_filter_diag_skb(struct sk_buff *skb);
/* Live count of hidden TCP sockets, maintained per socket lifecycle (no
 * hashinfo walk from a read path): sockstat subtracts it. */
notrace int nch_hidden_tcp_sock_count(void);
notrace int nch_hidden_tcp6_sock_count(void);
notrace int nch_hidden_udp_sock_count(void);
notrace int nch_hidden_udp6_sock_count(void);
notrace int nch_hidden_udplite_sock_count(void);
notrace int nch_hidden_udplite6_sock_count(void);
notrace int nch_hidden_raw_sock_count(void);
notrace int nch_hidden_raw6_sock_count(void);
notrace void nch_hidden_sock_acquire(struct sock *sk, u8 proto);
notrace void nch_hidden_sock_release(struct sock *sk);
notrace void nch_hidden_tcp_sock_acquire(struct sock *sk);
notrace void nch_hidden_tcp_sock_release(struct sock *sk);

#endif
