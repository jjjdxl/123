// SPDX-License-Identifier: GPL-2.0
/*
 * kinfo_spoof.c - 内核身份伪装
 *
 *   1) /sys/devices/soc0/{machine,family,soc_id,chip_id,chip_family,hw_platform}
 *      替换 dev_attr_*.show，返回华为值
 *   2) init_uts_ns.name.release / .version
 *      直接改写 UTS 命名空间，uname() 和 /proc/version 一起变
 *
 * 注意：uts 是内核静态数据，改完不可恢复（重启复原），所以不做 exit 还原。
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/device.h>
#include <linux/sysfs.h>
#include <linux/string.h>
#include <linux/kobject.h>
#include <linux/utsname.h>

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

typedef unsigned long (*kln_t)(const char *name);
static kln_t kln;
static struct kprobe kp_boot = { .symbol_name = "kallsyms_lookup_name" };

/* ---------------- 1) soc0 ---------------- */

struct soc_patch {
	const char *sym;
	const char *attr;	/* 属性名，用来匹配 */
	const char *value;
	struct device_attribute *da;
	ssize_t (*orig)(struct device *dev, struct device_attribute *attr, char *buf);
};

static struct soc_patch soc_patches[] = {
	{ .sym = "dev_attr_machine",  .attr = "machine",      .value = "kirin9000s" },
	{ .sym = "dev_attr_family",   .attr = "family",       .value = "HiSilicon"  },
	{ .sym = "dev_attr_soc_id",   .attr = "soc_id",       .value = "0"          },
	{ .sym = "dev_attr_chip_id",  .attr = "chip_id",      .value = "KIRIN9000S" },
	{ .sym = "dev_attr_chip_family", .attr = "chip_family", .value = "0x0"      },
	{ .sym = "dev_attr_hw_platform", .attr = "hw_platform", .value = "KIRIN"    },
};

static ssize_t soc_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	int i;

	for (i = 0; i < ARRAY_SIZE(soc_patches); i++) {
		if (soc_patches[i].attr &&
		    !strcmp(attr->attr.name, soc_patches[i].attr))
			return sprintf(buf, "%s\n", soc_patches[i].value);
	}
	return sprintf(buf, "\n");
}

/* ---------------- 2) UTS ---------------- */

static char *k_release = "6.12.58-kirin9000s";
module_param(k_release, charp, 0444);

static char *k_version = "#1 SMP PREEMPT Wed Mar 20 09:12:33 CST 2024";
module_param(k_version, charp, 0444);

static void patch_uts(void)
{
	struct uts_namespace *u = (struct uts_namespace *)kln("init_uts_ns");

	if (!u) {
		pr_warn("kinfo_spoof: init_uts_ns not found\n");
		return;
	}
	strscpy(u->name.release, k_release, sizeof(u->name.release));
	strscpy(u->name.version, k_version, sizeof(u->name.version));
	pr_info("kinfo_spoof: uts release=[%s]\n", u->name.release);
}


/* my_uname：内核另存的一份 uname 字符串，uname() 读它
 * 布局（实测）：release[65] @0, version[65] @65  —— 不是 struct new_utsname
 */
static void patch_my_uname(void)
{
	char *mu = (char *)kln("my_uname");

	if (!mu) {
		pr_info("kinfo_spoof: my_uname not found\n");
		return;
	}
	memset(mu, 0, 65);
	strscpy(mu, k_release, 65);
	memset(mu + 65, 0, 65);
	strscpy(mu + 65, k_version, 65);
	pr_info("kinfo_spoof: my_uname release=[%s] version=[%s]\n", mu, mu + 65);
}

static int __init ki_init(void)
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

	for (i = 0; i < ARRAY_SIZE(soc_patches); i++) {
		struct soc_patch *p = &soc_patches[i];

		p->da = (struct device_attribute *)kln(p->sym);
		if (!p->da) {
			pr_warn("kinfo_spoof: %s not found\n", p->sym);
			continue;
		}
		p->orig = p->da->show;
		p->da->show = soc_show;
		ok++;
	}
	pr_info("kinfo_spoof: patched %d soc attrs\n", ok);

	patch_uts();
	patch_my_uname();

	module_hide();
	return 0;
}

static void __exit ki_exit(void)
{
	int i;

	for (i = 0; i < ARRAY_SIZE(soc_patches); i++)
		if (soc_patches[i].da && soc_patches[i].orig)
			soc_patches[i].da->show = soc_patches[i].orig;
}

module_init(ki_init);
module_exit(ki_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("kinfo_spoof: soc0 + uts identity");
