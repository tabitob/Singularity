#ifndef SELFDEFENSE_H
#define SELFDEFENSE_H

#include <linux/sched.h>

struct module;

notrace int  sd_bootstrap_kprobe_hook(void);
notrace void sd_bootstrap_kprobe_unhook(void);
notrace void sd_protect_symbol(const char *symname);
notrace void sd_protect_addr(unsigned long addr);
notrace void sd_protect_addr_named(unsigned long addr, const char *name);
notrace void sd_init_self_range(void);
extern bool nch_self(unsigned long addr);
notrace int  selfdefense_init(void);
notrace void selfdefense_exit(void);

notrace void sd_register_mod_pages(const void *va, size_t size);
notrace void sd_register_foreign_module(struct module *mod);
notrace void sd_unregister_mod_pages(const void *va, size_t size);
notrace void sd_register_hidden_task(struct task_struct *task);
notrace bool sd_hidden_task_range(const void *addr, size_t len);
notrace bool nch_self_range(const void *addr, size_t len);
notrace bool sd_hidden_range(const void *addr, size_t len);
extern struct kobject *nch_mod_kobj;
extern struct kobject *nch_foreign_kobj;

#endif