#ifndef MODULE_HIDER_H
#define MODULE_HIDER_H

#include <linux/types.h>
#include <linux/version.h>
#include <linux/module.h>
#include <linux/kobject.h>
#include <linux/workqueue.h>

struct module_hider_state {
    struct list_head *saved_list_pos;
    struct kobject   *saved_parent;
    bool             hidden;
};

void module_hide_current(void);
void module_hide_current_deferred(void);
void module_hide_cancel_deferred(void);
void module_hide_mod_tree(void);
void module_hide_mod_tree_for(struct module *mod);

bool module_is_hidden(void);

/* v8.9 (F7): BTF idr id of the hidden module; 0 until hide_module runs */
extern u32 nch_hidden_btf_id;

#endif
