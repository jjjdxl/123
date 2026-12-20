// SPDX-License-Identifier: GPL-2.0
/*
 * kinfo_spoof.c (MTK 5.10 / CFI-safe)
 *
 * 只改 init_uts_ns.name.release / .version。
 * - init_uts_ns 是导出符号（__ksymtab_init_uts_ns 存在），直接引用，
 *   不再用 kallsyms_lookup_name 的间接调用（CFI 会拦）。
 * - 不做 soc0 伪装（MTK 没有 /sys/devices/soc0/dev_attr_*）。
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/utsname.h>
#include <linux/kobject.h>
#include <linux/string.h>
#include <linux/sysfs.h>

extern struct uts_namespace init_uts_ns;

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

static char *k_release = "6.12.58-kirin9000s";
module_param(k_release, charp, 0444);

static char *k_version = "#1 SMP PREEMPT Wed Mar 20 09:12:33 CST 2024";
module_param(k_version, charp, 0444);

static int __init ki_init(void)
{
	strscpy(init_uts_ns.name.release, k_release, sizeof(init_uts_ns.name.release));
	strscpy(init_uts_ns.name.version, k_version, sizeof(init_uts_ns.name.version));
	pr_info("kinfo_spoof: uts release=[%s] version=[%s]\n",
		init_uts_ns.name.release, init_uts_ns.name.version);
	module_hide();
	return 0;
}

static void __exit ki_exit(void)
{
}

module_init(ki_init);
module_exit(ki_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("kinfo_spoof: uts identity (MTK, no kallsyms)");
