// SPDX-License-Identifier: GPL-2.0
/*
 * cpu_reg_spoof.c (MTK 5.10 / CFI-safe)
 *
 * 伪装 /sys/devices/system/cpu/cpuN/regs/identification/{midr,revidr,smidr}_el1
 *
 * cpuregs_attr_* 是内核本地数据符号（不导出），不能 kprobe，
 * 因此改为**由 insmod 参数传入地址**：
 *   insmod cpu_reg_spoof.ko midr_addr=0x... revidr_addr=0x... smidr_addr=0x...
 * 地址从 /proc/kallsyms 读（需先 echo 0 > /proc/sys/kernel/kptr_restrict）。
 * 不再调用 kallsyms_lookup_name（CFI 会拦间接调用）。
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/sysfs.h>
#include <linux/kobject.h>
#include <linux/string.h>

static unsigned long midr_addr;
module_param(midr_addr, ulong, 0444);
static unsigned long revidr_addr;
module_param(revidr_addr, ulong, 0444);
static unsigned long smidr_addr;
module_param(smidr_addr, ulong, 0444);

static unsigned int midr_a = 0x411FD461;
module_param(midr_a, uint, 0444);
static unsigned int midr_b = 0x482FD422;
module_param(midr_b, uint, 0444);
static unsigned int midr_c = 0x482FD022;
module_param(midr_c, uint, 0444);

static unsigned int n_a = 4, n_b = 3;
module_param(n_a, uint, 0444);
module_param(n_b, uint, 0444);

struct reg_patch {
	const char *name;
	unsigned long *addr_param;
	struct kobj_attribute *ka;
	ssize_t (*orig_show)(struct kobject *, struct kobj_attribute *, char *);
};

static struct reg_patch patches[] = {
	{ .name = "midr_el1",   .addr_param = &midr_addr },
	{ .name = "revidr_el1", .addr_param = &revidr_addr },
	{ .name = "smidr_el1",  .addr_param = &smidr_addr },
};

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

	return sprintf(buf, "0x%016llx\n", val);
}

static bool hide = true;
module_param(hide, bool, 0444);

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

	for (i = 0; i < ARRAY_SIZE(patches); i++) {
		struct reg_patch *p = &patches[i];

		if (!*p->addr_param) {
			pr_warn("cpu_reg_spoof: %s addr not provided, skip\n", p->name);
			continue;
		}
		p->ka = (struct kobj_attribute *)*p->addr_param;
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
MODULE_DESCRIPTION("cpu_reg_spoof: fake regs/identification sysfs attrs (MTK)");
