// SPDX-License-Identifier: GPL-2.0
/*
 * Adapt KernelSU's sysfs removal (weishu, fefb02e578aa) for an unloadable LKM.
 * Attribute retirement follows Linux kernel/module/{sysfs.c,../params.c}.
 */

#include <linux/kobject.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/sysfs.h>

#include "kasumi_module_sysfs.h"

#ifdef CONFIG_SYSFS
/* Private metadata prefixes from kernel/params.c and kernel/module.c (or
 * kernel/module/sysfs.c). Only the prefixes are accessed; the variable-sized
 * tails remain owned by their original allocations. Kbuild detects the newer
 * notes/sections allocation layouts from the target kernel sources.
 */
struct kasumi_module_param_attrs {
	unsigned int num;
	struct attribute_group grp;
};

#if defined(CONFIG_KALLSYMS) && !defined(KASUMI_MODULE_NOTES_USE_GROUP)
struct kasumi_module_notes_attrs {
	struct kobject *dir;
};
#endif

static void kasumi_module_param_attrs_remove(struct module *mod)
{
	struct kasumi_module_param_attrs *attrs = (void *)mod->mkobj.mp;

	if (!attrs)
		return;
	sysfs_remove_group(&mod->mkobj.kobj, &attrs->grp);
	kfree(attrs->grp.attrs);
	kfree(attrs);
	mod->mkobj.mp = NULL;
}

#ifdef CONFIG_KALLSYMS
static bool kasumi_notes_attrs_detached;
static bool kasumi_sect_attrs_detached;

static void kasumi_module_notes_attrs_detach(struct module *mod)
{
#ifdef KASUMI_MODULE_NOTES_USE_GROUP
	struct attribute_group *grp = (void *)mod->notes_attrs;

	if (!grp)
		return;
	sysfs_remove_group(&mod->mkobj.kobj, grp);
#else
	struct kasumi_module_notes_attrs *attrs = (void *)mod->notes_attrs;

	if (!attrs)
		return;
	if (attrs->dir) {
		/* Drain readers and unlink the sysfs directory now while
		 * keeping mod->notes_attrs readable for post-init notifiers
		 * such as MediaTek mrdump until module exit.
		 */
		kobject_del(attrs->dir);
		kobject_put(attrs->dir);
		attrs->dir = NULL;
	}
#endif
	kasumi_notes_attrs_detached = true;
}

static void kasumi_module_notes_attrs_free(struct module *mod)
{
	if (!kasumi_notes_attrs_detached)
		return;
	kasumi_notes_attrs_detached = false;
	if (!mod->notes_attrs)
		return;
#ifdef KASUMI_MODULE_NOTES_USE_GROUP
	{
		struct attribute_group *grp = (void *)mod->notes_attrs;

		kfree(grp->bin_attrs);
	}
#endif
	kfree(mod->notes_attrs);
	mod->notes_attrs = NULL;
}

static void kasumi_module_sect_attrs_detach(struct module *mod)
{
	struct attribute_group *grp = (void *)mod->sect_attrs;

	if (!grp)
		return;
	/* Detach the sections sysfs group now, but keep mod->sect_attrs
	 * intact until module exit so post-init module notifiers (such as
	 * MediaTek mrdump's load_ko_addr_list) can still inspect it.
	 */
	sysfs_remove_group(&mod->mkobj.kobj, grp);
	kasumi_sect_attrs_detached = true;
}

static void kasumi_module_sect_attrs_free(struct module *mod)
{
	struct attribute_group *grp;
	unsigned int i;

	if (!kasumi_sect_attrs_detached)
		return;
	kasumi_sect_attrs_detached = false;
	grp = (void *)mod->sect_attrs;
	if (!grp)
		return;
	if (grp->bin_attrs) {
		for (i = 0; grp->bin_attrs[i]; i++)
			kfree(grp->bin_attrs[i]->attr.name);
#ifdef KASUMI_MODULE_SECT_SEPARATE_BIN_ATTRS
		kfree(grp->bin_attrs);
#endif
	}
	kfree(mod->sect_attrs);
	mod->sect_attrs = NULL;
}
#endif
#endif

void kasumi_module_sysfs_hide(void)
{
#ifdef CONFIG_SYSFS
	struct module *mod = THIS_MODULE;
	struct module_attribute *attr;

	/* Init and exit are serialized by the module loader. Keep its original
	 * kobject reference: mod_kobject_put() must still complete at unload.
	 */
	if (!mod->mkobj.kobj.state_in_sysfs)
		return;

	/* Retire sysfs entries while their parent still exists. kobject_del()
	 * alone leaves metadata that the module loader later removes through a
	 * NULL sysfs parent. Keep notes_attrs and sect_attrs allocated until
	 * module_exit so MODULE_STATE_LIVE notifiers and late scanners can
	 * still read them without hitting NULL pointers.
	 */
	for (attr = mod->modinfo_attrs; attr->attr.name; attr++) {
		sysfs_remove_file(&mod->mkobj.kobj, &attr->attr);
		if (attr->free)
			attr->free(mod);
	}
	/* Keep the original array as an empty, terminated list for the loader
	 * to free at unload. Neither hiding nor unloading needs new memory.
	 */
	mod->modinfo_attrs[0].attr.name = NULL;
	kasumi_module_param_attrs_remove(mod);
#ifdef CONFIG_KALLSYMS
	kasumi_module_notes_attrs_detach(mod);
	kasumi_module_sect_attrs_detach(mod);
#endif
	kobject_del(&mod->mkobj.kobj);
#endif
}

void kasumi_module_sysfs_exit(void)
{
#if defined(CONFIG_SYSFS) && defined(CONFIG_KALLSYMS)
	struct module *mod = THIS_MODULE;

	kasumi_module_notes_attrs_free(mod);
	kasumi_module_sect_attrs_free(mod);
#endif
}
