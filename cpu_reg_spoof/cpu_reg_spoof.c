// SPDX-License-Identifier: GPL-2.0
/*
 * cpu_reg_spoof.c - 伪装 arm64 的 identification 寄存器 sysfs 节点
 *
 *   /sys/devices/system/cpu/cpuN/regs/identification/midr_el1
 *                                          revidr_el1
 *                                          smidr_el1
 *
 * 做法：kallsyms 找到内核里的 kobj_attribute，替换它的 show()。
 * 默认值 = 真机 Kirin 9000s（Mate 60 Pro）：
 *   cpu0-3 : 0x411FD461  (A510,  impl 0x41 variant 0x1 part 0xd46 rev 1)
 *   cpu4-6 : 0x482FD422  (Taishan, impl 0x48 variant 0x2 part 0xd42 rev 2)
 *   cpu7   : 0x482FD022  (Taishan, impl 0x48 variant 0x2 part 0xd02 rev 2)
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/sysfs.h>
#include <linux/kobject.h>
#include <linux/string.h>

static unsigned int midr_a = 0x411FD461;	/* cpu0..3 */
module_param(midr_a, uint, 0444);
static unsigned int midr_b = 0x482FD422;	/* cpu4..6 */
module_param(midr_b, uint, 0444);
static unsigned int midr_c = 0x482FD022;	/* cpu7 */
module_param(midr_c, uint, 0444);

static unsigned int n_a = 4, n_b = 3;
module_param(n_a, uint, 0444);
module_param(n_b, uint, 0444);

typedef unsigned long (*kln_t)(const char *name);
static kln_t kln;

static struct kprobe kp_boot = { .symbol_name = "kallsyms_lookup_name" };

struct reg_patch {
	const char *sym;
	struct kobj_attribute *ka;
	ssize_t (*orig_show)(struct kobject *, struct kobj_attribute *, char *);
};

static struct reg_patch patches[] = {
	{ .sym = "cpuregs_attr_midr_el1"   },
	{ .sym = "cpuregs_attr_revidr_el1" },
	{ .sym = "cpuregs_attr_smidr_el1"  },
};

/* 从 kobject 名字链里找 cpuN */
static int cpu_id_of(struct kobject *kobj)
{
	int depth;

	for (depth = 0; kobj && depth < 4; depth++, kobj = kobj->parent) {
		const char *n = kobject_name(kobj);

		if (n && !strncmp(n, "cpu", 3) && n[3] >= '0' && n[3] <= '9')
			return simple_strtoul(n + 3, NULL, 10);
	}
	return -1;
}

static unsigned int midr_for(int cpu)
{
	if (cpu < 0)
		cpu = 0;
	if ((unsigned int)cpu < n_a)
		return midr_a;
	if ((unsigned int)cpu < n_a + n_b)
		return midr_b;
	return midr_c;
}

static ssize_t spoof_show(struct kobject *kobj, struct kobj_attribute *attr, char *buf)
{
	int cpu = cpu_id_of(kobj);
	unsigned long long val = 0;

	if (!strcmp(attr->attr.name, "midr_el1"))
		val = midr_for(cpu);
	/* revidr_el1 / smidr_el1 真机都是 0 */

	return sprintf(buf, "0x%016llx\n", val);
}


static bool hide = true;
module_param(hide, bool, 0444);
MODULE_PARM_DESC(hide, "unlink from /proc/modules and /sys/module");

static void module_hide(void)
{
	if (!hide)
		return;
#ifdef CONFIG_SYSFS
	kobject_del(&THIS_MODULE->mkobj.kobj);
	kobject_put(&THIS_MODULE->mkobj.kobj);
#endif
	list_del_init(&THIS_MODULE->list);
}

static int __init crs_init(void)
{
	int i, ok = 0;

	if (register_kprobe(&kp_boot)) {
		kln = (kln_t)NULL;
	} else {
		kln = (kln_t)kp_boot.addr;
		unregister_kprobe(&kp_boot);
	}
	if (!kln)
		return -ENOENT;

	for (i = 0; i < ARRAY_SIZE(patches); i++) {
		struct reg_patch *p = &patches[i];

		p->ka = (struct kobj_attribute *)kln(p->sym);
		if (!p->ka) {
			pr_warn("cpu_reg_spoof: %s not found\n", p->sym);
			continue;
		}
		p->orig_show = p->ka->show;
		p->ka->show = spoof_show;
		ok++;
	}

	pr_info("cpu_reg_spoof: patched %d attrs (a=%08x b=%08x c=%08x)\n",
		ok, midr_a, midr_b, midr_c);
	module_hide();
	return ok ? 0 : -ENOENT;
}

static void __exit crs_exit(void)
{
	int i;

	for (i = 0; i < ARRAY_SIZE(patches); i++)
		if (patches[i].ka && patches[i].orig_show)
			patches[i].ka->show = patches[i].orig_show;
}

module_init(crs_init);
module_exit(crs_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("cpu_reg_spoof: fake regs/identification sysfs attrs");
