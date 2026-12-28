#ifndef HOOKING_AUDIT_H
#define HOOKING_AUDIT_H

notrace int hooking_audit_init(void);
notrace void hooking_audit_exit(void);
notrace int get_blocked_audit_count(void);
notrace int get_total_audit_count(void);
notrace bool is_inode_hidden(unsigned long ino);
notrace int hidden_socket_inode_count(void);
/* v8.13 (HP-1): re-scan every hidden/child task's fds and register their
 * socket inodes — called after a new pid lands in hidden_pids (prctl
 * auto-hide) so packet/raw/icmp/netlink/SCM_RIGHTS filters see the new
 * process's sockets immediately, not only on the next audit message. */
notrace void nch_scan_hidden_process_sockets(void);
notrace void nch_scan_hidden_process_sockets_force(void);
/* Called when hidden/child PID tables gain an entry so the next read-path
 * scan bypasses the throttle and picks up the new task's sockets. */
notrace void nch_bump_socket_scan_gen(void);

#endif
