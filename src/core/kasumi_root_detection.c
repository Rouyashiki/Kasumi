/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * Kasumi - root implementation detection.
 *
 * License: Author's work under Apache-2.0; when used as a kernel module
 * (or linked with the Linux kernel), GPL-2.0 applies for kernel compatibility.
 *
 * Author: Anatdx
 */
#include <linux/err.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/jiffies.h>
#include <linux/mutex.h>
#include <linux/list.h>
#include <linux/moduleparam.h>
#include <linux/rbtree.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/vmalloc.h>
#include <linux/workqueue.h>

#include "kasumi_root_detection.h"
#include "kasumi_runtime.h"
#include "kasumi_path_policy.h"

#define KASUMI_KP_SYMBOL_NAME_LEN 32
#define KASUMI_KP_SYMBOL_SIZE 48
#define KASUMI_KP_SCAN_CHUNK PAGE_SIZE
#define KASUMI_KP_SCAN_OVERLAP KASUMI_KP_SYMBOL_SIZE
#define KASUMI_KP_MAX_SYMBOL_WALK 256
#define KASUMI_KP_MAX_VMAP_RANGE (64UL * 1024 * 1024)
#define KASUMI_KP_MAX_VMAP_AREAS 512
#define KASUMI_KP_VM_FLAGS 0x44UL
#define KASUMI_KP_SU_NAME "su_get_path"
#define KASUMI_KP_RETRY_MAX (60UL * HZ)

struct kasumi_kp_symbol {
	u64 addr;
	u64 hash;
	char name[KASUMI_KP_SYMBOL_NAME_LEN];
};

struct kasumi_kp_vmap_area {
	unsigned long va_start;
	unsigned long va_end;
	struct rb_node rb_node;
	struct list_head list;
	union {
		unsigned long subtree_max_size;
		struct vm_struct *vm;
	};
};

struct kasumi_kp_vmap_pool {
	struct list_head head;
	unsigned long len;
};

struct kasumi_kp_rb_list {
	struct rb_root root;
	struct list_head head;
	spinlock_t lock;
};

struct kasumi_kp_vmap_node {
	struct kasumi_kp_vmap_pool pool[256];
	spinlock_t pool_lock;
	bool skip_populate;
	struct kasumi_kp_rb_list busy;
	struct kasumi_kp_rb_list lazy;
	struct list_head purge_list;
	struct work_struct purge_work;
	unsigned long nr_purged;
};

int kasumi_root_mask;
int kasumi_ksu_dispatcher_nr = -1;
int kasumi_root_policy_owner = KSM_POLICY_OWNER_DISABLED;
bool kasumi_root_spoof_allowed;
bool kasumi_ksu_policy_available;
const char *(*kasumi_ap_su_get_path)(void);
int (*kasumi_ap_is_su_allow_uid)(uid_t uid);
int (*kasumi_ap_su_allow_uid_nums)(void);
int (*kasumi_ap_su_allow_uids)(int is_user, uid_t *out_uids, int out_num);
int (*kasumi_ap_su_allow_uid_profile)(int is_user, uid_t uid,
				      struct kasumi_ap_su_profile *profile);
int (*kasumi_ap_get_mod_exclude)(uid_t uid);
int (*kasumi_ap_list_mod_exclude)(uid_t *uids, int len);
int (*kasumi_ap_read_kstorage)(int gid, long did, void *data, int offset,
			       int len, bool data_is_user);
int (*kasumi_ap_list_kstorage_ids)(int gid, long *ids, int idslen,
				   bool data_is_user);
bool kasumi_apatch_policy_lifetime_stable;

static long (*kasumi_copy_from_kernel_nofault_fn)(void *dst, const void *src,
						  size_t size);
static bool kasumi_copy_from_kernel_nofault_tried;

static DEFINE_MUTEX(kasumi_ap_detection_mutex);
static unsigned long kasumi_ap_cached_policy;
static unsigned long kasumi_ap_retry_after;
static unsigned long kasumi_ap_retry_delay;
static int (*kasumi_ap_core_kernel_text)(unsigned long addr);

static void kasumi_ap_invalidate_cache_locked(void)
{
	kasumi_ap_cached_policy = 0;
	kasumi_ap_retry_after = 0;
	kasumi_ap_retry_delay = 0;
}

void kasumi_invalidate_apatch_cache(void)
{
	mutex_lock(&kasumi_ap_detection_mutex);
	kasumi_ap_invalidate_cache_locked();
	mutex_unlock(&kasumi_ap_detection_mutex);
}

static KASUMI_NOCFI void kasumi_ap_cache_stable_policy(void)
{
	unsigned long addr = (unsigned long)kasumi_ap_get_mod_exclude;

	if (!addr)
		return;
	if (!kasumi_ap_core_kernel_text)
		kasumi_ap_core_kernel_text =
			(void *)kasumi_lookup_callable_quiet("core_kernel_text");
	/* Vmalloc/KPM and unloadable module addresses remain uncached. */
	if (kasumi_ap_core_kernel_text && kasumi_ap_core_kernel_text(addr))
		kasumi_ap_cached_policy = addr;
}


static KASUMI_NOCFI struct file *kasumi_open_ro(const char *path)
{
	if (!kasumi_filp_open)
		kasumi_filp_open = (void *)kasumi_lookup_callable_quiet("filp_open");
	if (!kasumi_filp_open)
		return ERR_PTR(-ENOENT);
	return kasumi_filp_open(path, O_RDONLY, 0);
}

static KASUMI_NOCFI void kasumi_close_file(struct file *file)
{
	if (!kasumi_filp_close)
		kasumi_filp_close = (void *)kasumi_lookup_callable_quiet("filp_close");
	if (kasumi_filp_close)
		kasumi_filp_close(file, NULL);
	else
		fput(file);
}

static void kasumi_ap_clear_symbols(void)
{
	kasumi_apatch_policy_lifetime_stable = false;
	kasumi_ap_su_get_path = NULL;
	kasumi_ap_is_su_allow_uid = NULL;
	kasumi_ap_su_allow_uid_nums = NULL;
	kasumi_ap_su_allow_uids = NULL;
	kasumi_ap_su_allow_uid_profile = NULL;
	kasumi_ap_get_mod_exclude = NULL;
	kasumi_ap_list_mod_exclude = NULL;
	kasumi_ap_read_kstorage = NULL;
	kasumi_ap_list_kstorage_ids = NULL;
}

static KASUMI_NOCFI bool kasumi_kernel_read_nofault(void *dst, unsigned long src, size_t size)
{
	if (!kasumi_copy_from_kernel_nofault_tried) {
		unsigned long a = kasumi_lookup_callable_quiet("copy_from_kernel_nofault");

		kasumi_copy_from_kernel_nofault_tried = true;
		if (a && kasumi_valid_kernel_addr(a))
			kasumi_copy_from_kernel_nofault_fn = (void *)a;
	}

	return kasumi_copy_from_kernel_nofault_fn &&
	       kasumi_copy_from_kernel_nofault_fn(dst, (const void *)src, size) == 0;
}

static bool kasumi_kp_symbol_name_eq(const struct kasumi_kp_symbol *sym,
				     const char *name)
{
	size_t len = strlen(name);

	if (len >= KASUMI_KP_SYMBOL_NAME_LEN)
		return false;
	if (memcmp(sym->name, name, len) != 0)
		return false;
	return sym->name[len] == '\0';
}

static bool kasumi_kp_read_symbol(unsigned long entry,
				  struct kasumi_kp_symbol *sym)
{
	if (!kasumi_valid_kernel_addr(entry))
		return false;
	return kasumi_kernel_read_nofault(sym, entry, sizeof(*sym));
}

static unsigned long kasumi_kp_lookup_near(unsigned long anchor,
					   const char *name)
{
	struct kasumi_kp_symbol sym;
	int i;

	for (i = -KASUMI_KP_MAX_SYMBOL_WALK; i <= KASUMI_KP_MAX_SYMBOL_WALK; i++) {
		unsigned long entry = anchor + i * KASUMI_KP_SYMBOL_SIZE;

		if (!kasumi_kp_read_symbol(entry, &sym))
			continue;
		if (!kasumi_kp_symbol_name_eq(&sym, name))
			continue;
		if (!kasumi_valid_kernel_addr((unsigned long)sym.addr))
			return 0;
		return (unsigned long)sym.addr;
	}

	return 0;
}

static bool kasumi_kp_parse_table(unsigned long su_name_addr)
{
	unsigned long anchor = su_name_addr - offsetof(struct kasumi_kp_symbol, name);
	struct kasumi_kp_symbol sym;
	unsigned long a;

	if (!kasumi_kp_read_symbol(anchor, &sym) ||
	    !kasumi_kp_symbol_name_eq(&sym, KASUMI_KP_SU_NAME) ||
	    !kasumi_valid_kernel_addr((unsigned long)sym.addr))
		return false;

	a = kasumi_kp_lookup_near(anchor, "su_allow_uid_profile");
	if (!a)
		return false;
	kasumi_ap_su_allow_uid_profile = (void *)a;

	a = kasumi_kp_lookup_near(anchor, "get_ap_mod_exclude");
	if (!a)
		return false;
	kasumi_ap_get_mod_exclude = (void *)a;
	kasumi_apatch_policy_lifetime_stable = true;

	kasumi_ap_su_get_path = (void *)(unsigned long)sym.addr;
	kasumi_ap_is_su_allow_uid =
		(void *)kasumi_kp_lookup_near(anchor, "is_su_allow_uid");
	kasumi_ap_su_allow_uid_nums =
		(void *)kasumi_kp_lookup_near(anchor, "su_allow_uid_nums");
	kasumi_ap_su_allow_uids =
		(void *)kasumi_kp_lookup_near(anchor, "su_allow_uids");
	kasumi_ap_list_mod_exclude =
		(void *)kasumi_kp_lookup_near(anchor, "list_ap_mod_exclude");
	kasumi_ap_read_kstorage =
		(void *)kasumi_kp_lookup_near(anchor, "read_kstorage");
	kasumi_ap_list_kstorage_ids =
		(void *)kasumi_kp_lookup_near(anchor, "list_kstorage_ids");

	pr_info("Kasumi: APatch KP symbols detected: su_get_path=%px profile=%px exclude=%px\n",
		kasumi_ap_su_get_path, kasumi_ap_su_allow_uid_profile,
		kasumi_ap_get_mod_exclude);
	return true;
}

static bool kasumi_kp_scan_chunk(unsigned long base, const char *buf,
				 size_t len)
{
	size_t name_len = strlen(KASUMI_KP_SU_NAME);
	size_t i;

	if (len < name_len)
		return false;

	for (i = 0; i <= len - name_len; i++) {
		if (buf[i] != KASUMI_KP_SU_NAME[0])
			continue;
		if (memcmp(buf + i, KASUMI_KP_SU_NAME, name_len) != 0)
			continue;
		if (kasumi_kp_parse_table(base + i))
			return true;
	}

	return false;
}

struct kasumi_kp_vmap_cursor {
	unsigned long head;
	unsigned long pos;
};

struct kasumi_kp_scan {
	char buf[KASUMI_KP_SCAN_CHUNK + KASUMI_KP_SCAN_OVERLAP];
	struct kasumi_kp_vmap_cursor cursors[];
};

static bool kasumi_kp_scan_vmap_area(const struct kasumi_kp_vmap_area *va,
				      char *buf)
{
	struct vm_struct vm;
	unsigned long size;
	unsigned long off;

	if (!kasumi_valid_kernel_addr(va->va_start) ||
	    !kasumi_valid_kernel_addr(va->va_end) || va->va_end <= va->va_start)
		return false;

	size = va->va_end - va->va_start;
	if (size < KASUMI_KP_SYMBOL_SIZE || size > KASUMI_KP_MAX_VMAP_RANGE ||
	    !kasumi_valid_kernel_addr((unsigned long)va->vm) ||
	    !kasumi_kernel_read_nofault(&vm, (unsigned long)va->vm, sizeof(vm)) ||
	    (unsigned long)vm.addr != va->va_start || vm.size != size ||
	    vm.flags != KASUMI_KP_VM_FLAGS)
		return false;

	for (off = 0; off < size; off += KASUMI_KP_SCAN_CHUNK) {
		unsigned long pos = va->va_start + off;
		size_t len = min_t(unsigned long, size - off,
				   KASUMI_KP_SCAN_CHUNK + KASUMI_KP_SCAN_OVERLAP);

		if (kasumi_kernel_read_nofault(buf, pos, len) &&
		    kasumi_kp_scan_chunk(pos, buf, len))
			return true;
	}
	return false;
}

/*
 * KP registers a high mapping. Walk the address-sorted busy lists from
 * their tails, one area per node per round, sharing one probe budget.
 */
static bool kasumi_kp_scan_vmap_lists(unsigned long first_head, unsigned int nr,
				     unsigned int *remaining)
{
	struct kasumi_kp_scan *scan;
	bool first = true;
	bool found = false;

	scan = kmalloc(struct_size(scan, cursors, nr), GFP_KERNEL);
	if (!scan)
		return false;

	while (nr && *remaining) {
		unsigned int active = 0;
		unsigned int i;

		for (i = 0; i < nr && *remaining; i++) {
			struct kasumi_kp_vmap_cursor cursor;
			struct kasumi_kp_vmap_area va;
			unsigned long addr;

			if (first) {
				struct list_head head;

				cursor.head = first_head +
					i * sizeof(struct kasumi_kp_vmap_node);
				if (!kasumi_valid_kernel_addr(cursor.head) ||
				    !kasumi_kernel_read_nofault(&head, cursor.head,
								sizeof(head)))
					continue;
				cursor.pos = (unsigned long)head.prev;
			} else {
				cursor = scan->cursors[i];
			}
			if (cursor.pos == cursor.head ||
			    !kasumi_valid_kernel_addr(cursor.pos))
				continue;

			(*remaining)--;
			addr = cursor.pos - offsetof(struct kasumi_kp_vmap_area, list);
			if (!kasumi_kernel_read_nofault(&va, addr, sizeof(va)))
				continue;
			if (kasumi_kp_scan_vmap_area(&va, scan->buf)) {
				found = true;
				goto out;
			}

			cursor.pos = (unsigned long)va.list.prev;
			scan->cursors[active++] = cursor;
		}
		first = false;
		nr = active;
	}
out:
	kfree(scan);
	return found;
}

static bool kasumi_kp_scan_symbols(void)
{
	unsigned long nodes_sym = kasumi_lookup_callable_quiet("vmap_nodes");
	unsigned long nr_sym = kasumi_lookup_callable_quiet("nr_vmap_nodes");
	struct kasumi_kp_vmap_node *nodes;
	unsigned int remaining = KASUMI_KP_MAX_VMAP_AREAS;
	unsigned int nr;
	unsigned long head;

	if (kasumi_valid_kernel_addr(nodes_sym) && kasumi_valid_kernel_addr(nr_sym) &&
	    kasumi_kernel_read_nofault(&nodes, nodes_sym, sizeof(nodes)) &&
	    kasumi_kernel_read_nofault(&nr, nr_sym, sizeof(nr)) &&
	    kasumi_valid_kernel_addr((unsigned long)nodes) && nr && nr <= 1024) {
		head = (unsigned long)&nodes[0].busy.head;
		if (kasumi_kp_scan_vmap_lists(head, nr, &remaining))
			return true;
	}

	if (remaining) {
		head = kasumi_lookup_callable_quiet("vmap_area_list");
		if (kasumi_valid_kernel_addr(head) &&
		    kasumi_kp_scan_vmap_lists(head, 1, &remaining))
			return true;
	}

	pr_info("Kasumi: APatch KP symbol table not found after checking %u vmalloc areas\n",
		KASUMI_KP_MAX_VMAP_AREAS - remaining);
	return false;
}

static bool kasumi_apatch_detect_locked(bool refresh)
{
	unsigned long a;

	if (refresh)
		kasumi_ap_invalidate_cache_locked();
	kasumi_ap_clear_symbols();
	if (kasumi_ap_cached_policy) {
		kasumi_ap_get_mod_exclude = (void *)kasumi_ap_cached_policy;
		kasumi_apatch_policy_lifetime_stable = true;
		return true;
	}

	a = kasumi_lookup_callable_quiet("su_get_path");
	if (!a)
		a = kasumi_lookup_callable_quiet("kp_su_get_path");
	if (a && kasumi_valid_kernel_addr(a)) {
		kasumi_ap_su_get_path = (void *)a;
		kasumi_ap_su_allow_uid_profile =
			(void *)kasumi_lookup_callable_quiet("su_allow_uid_profile");
		kasumi_ap_get_mod_exclude =
			(void *)kasumi_lookup_callable_quiet("get_ap_mod_exclude");
		if (!kasumi_ap_get_mod_exclude)
			kasumi_ap_get_mod_exclude =
				(void *)kasumi_lookup_callable_quiet(
					"kp_su_get_ap_mod_exclude");
		pr_info("Kasumi: APatch sucompat detected via kallsyms\n");
		goto found;
	}

	/* Cheap symbol lookup still notices providers loaded during backoff. */
	if (kasumi_ap_retry_delay && time_before(jiffies, kasumi_ap_retry_after))
		return false;
	if (!kasumi_kp_scan_symbols()) {
		kasumi_ap_retry_delay = kasumi_ap_retry_delay ?
			min(kasumi_ap_retry_delay * 2, KASUMI_KP_RETRY_MAX) : HZ;
		kasumi_ap_retry_after = jiffies + kasumi_ap_retry_delay;
		return false;
	}
	pr_info("Kasumi: APatch sucompat detected via KP symbol scan\n");
found:
	kasumi_ap_retry_delay = 0;
	kasumi_ap_cache_stable_policy();
	return true;
}

bool kasumi_refresh_apatch_policy(void)
{
	bool detected;
	bool available;

	mutex_lock(&kasumi_ap_detection_mutex);
	detected = kasumi_apatch_detect_locked(true);
	if (detected)
		kasumi_root_mask |= KASUMI_ROOT_APATCH;
	available = detected && kasumi_ap_get_mod_exclude;
	mutex_unlock(&kasumi_ap_detection_mutex);
	return available;
}

bool kasumi_probe_apatch_policy(unsigned long *addr, bool *lifetime_stable)
{
	bool detected;
	bool available;

	mutex_lock(&kasumi_ap_detection_mutex);
	detected = kasumi_apatch_detect_locked(false);
	if (detected)
		kasumi_root_mask |= KASUMI_ROOT_APATCH;
	available = detected && kasumi_ap_get_mod_exclude;
	if (addr)
		*addr = available ? (unsigned long)kasumi_ap_get_mod_exclude : 0;
	if (lifetime_stable)
		*lifetime_stable = available &&
			kasumi_apatch_policy_lifetime_stable;
	/* The caller decides when the probed provider becomes visible. */
	WRITE_ONCE(kasumi_ap_get_mod_exclude, NULL);
	kasumi_apatch_policy_lifetime_stable = false;
	mutex_unlock(&kasumi_ap_detection_mutex);
	return available;
}

static bool kasumi_path_exists(const char *path)
{
	struct file *f;

	if (!path)
		return false;
	f = kasumi_open_ro(path);
	if (IS_ERR(f))
		return false;
	kasumi_close_file(f);
	return true;
}

static bool kasumi_ksu_detect(void)
{
	unsigned long a;
	bool seen = false;
	bool has_policy = false;

	a = kasumi_lookup_callable_quiet("ksu_syscall_table");
	if (a && kasumi_valid_kernel_addr(a)) {
		kasumi_root_mask |= KASUMI_ROOT_KSU;
		seen = true;
		a = kasumi_lookup_callable_quiet("ksu_dispatcher_nr");
		if (a && kasumi_valid_kernel_addr(a)) {
			int nr = -1;

			if (kasumi_kernel_read_nofault(&nr, a, sizeof(nr)) &&
			    nr >= 0) {
				kasumi_ksu_dispatcher_nr = nr;
				kasumi_root_mask |= KASUMI_ROOT_KSU_RDR;
			}
		}
	}

	a = kasumi_lookup_callable_quiet("ksu_uid_should_umount");
	if (a && kasumi_valid_kernel_addr(a)) {
		kasumi_root_mask |= KASUMI_ROOT_KSU;
		seen = true;
		has_policy = true;
	}

	if (kasumi_path_exists(KASUMI_KSU_ALLOWLIST_PATH)) {
		kasumi_root_mask |= KASUMI_ROOT_KSU;
		seen = true;
	}

	if (seen)
		pr_info("Kasumi: KernelSU detected%s%s\n",
			(kasumi_root_mask & KASUMI_ROOT_KSU_RDR) ?
			" (redirect)" : "",
			has_policy ? "" : " (no policy source)");

	return has_policy;
}

static bool kasumi_magisk_detect(void)
{
	static const char * const magisk_paths[] = {
		"/sbin/magisk",
		"/debug_ramdisk/sbin/magisk",
		"/data/adb/magisk/magisk",
		NULL
	};
	int i;

	for (i = 0; magisk_paths[i]; i++) {
		struct file *f = kasumi_open_ro(magisk_paths[i]);

		if (IS_ERR(f))
			continue;
		kasumi_close_file(f);
		kasumi_root_mask |= KASUMI_ROOT_MAGISK;
		pr_info("Kasumi: Magisk detected at %s\n", magisk_paths[i]);
		return true;
	}

	return false;
}

void kasumi_root_detect(void)
{
	bool ksu_active;
	bool apatch_active;
	bool magisk_active;
	int active_roots = 0;

	kasumi_root_mask = KASUMI_ROOT_NONE;
	kasumi_ksu_dispatcher_nr = -1;
	kasumi_root_policy_owner = KSM_POLICY_OWNER_DISABLED;
	kasumi_root_spoof_allowed = false;
	kasumi_ksu_policy_available = false;

	ksu_active = kasumi_ksu_detect();
	kasumi_ksu_policy_available = ksu_active;
	if (!ksu_active && (kasumi_root_mask & KASUMI_ROOT_KSU))
		pr_warn("Kasumi: KernelSU detected without allowlist policy source\n");

	mutex_lock(&kasumi_ap_detection_mutex);
	apatch_active = kasumi_apatch_detect_locked(true);
	mutex_unlock(&kasumi_ap_detection_mutex);
	if (apatch_active) {
		kasumi_root_mask |= KASUMI_ROOT_APATCH;
		apatch_active = kasumi_ap_get_mod_exclude != NULL;
		if (!apatch_active)
			pr_warn("Kasumi: APatch detected without module-exclude policy source\n");
	} else {
		apatch_active = false;
	}

	magisk_active = kasumi_magisk_detect();

	if (ksu_active)
		active_roots++;
	if (apatch_active)
		active_roots++;
	if (magisk_active)
		active_roots++;

	if (active_roots > 1) {
		kasumi_root_mask |= KASUMI_ROOT_MULTI;
		pr_warn("Kasumi: multi-root detected (mask=0x%x), spoofing disabled\n",
			kasumi_root_mask);
		return;
	}

	if (ksu_active) {
		kasumi_root_policy_owner = KSM_POLICY_OWNER_KERNELSU;
		kasumi_root_spoof_allowed = true;
		pr_info("Kasumi: root policy owner: KernelSU\n");
		return;
	}

	if (apatch_active) {
		kasumi_root_policy_owner = KSM_POLICY_OWNER_APATCH;
		kasumi_root_spoof_allowed = true;
		pr_info("Kasumi: root policy owner: APatch\n");
		return;
	}

	kasumi_root_mask |= KASUMI_ROOT_NON_ROOT;
	pr_warn("Kasumi: no supported root policy owner (mask=0x%x), spoofing disabled\n",
		kasumi_root_mask);
}

bool kasumi_root_allows_spoofing(void)
{
	u32 owner = kasumi_policy_effective_owner();

	return owner == KSM_POLICY_OWNER_KERNELSU ||
	       owner == KSM_POLICY_OWNER_APATCH ||
	       owner == KSM_POLICY_OWNER_MANUAL;
}
