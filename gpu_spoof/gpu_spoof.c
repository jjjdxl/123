// SPDX-License-Identifier: GPL-2.0
/*
 * gpu_spoof.c - 伪装 /sys/class/kgsl/kgsl-3d0/gpu_model
 *
 * 两条路一起走，哪条生效都行：
 *   1) 直接替换 dev_attr_gpu_model.show（struct device_attribute）
 *   2) kretprobe 兜住 gpu_model_show / _gpu_model_show，把输出缓冲区改掉
 *
 * 默认值：Maleoon910（Kirin 9000s 的 GPU）
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/device.h>
#include <linux/sysfs.h>
#include <linux/string.h>
#include <linux/kobject.h>

static char *gpu_name = "Maleoon910";
module_param(gpu_name, charp, 0444);
MODULE_PARM_DESC(gpu_name, "fake GPU model string");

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

/* ---------- 1) 改 device_attribute.show ---------- */
typedef unsigned long (*kln_t)(const char *name);
static kln_t kln;

static struct kprobe kp_boot = { .symbol_name = "kallsyms_lookup_name" };

static struct device_attribute *gpu_attr;
static ssize_t (*orig_show)(struct device *dev, struct device_attribute *attr, char *buf);

static ssize_t fake_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	return sprintf(buf, "%s\n", gpu_name);
}

/* ---------- 2) kretprobe 兜底 ---------- */
struct kr_buf {
	char *buf;
};

static int kr_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	((struct kr_buf *)ri->data)->buf = (char *)regs->regs[2];
	return 0;
}

static int kr_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	char *buf = ((struct kr_buf *)ri->data)->buf;
	int n;

	if (!buf)
		return 0;
	n = snprintf(buf, 64, "%s\n", gpu_name);
	regs->regs[0] = n;	/* 改返回值 */
	return 0;
}

#define KR_INIT(name, sym) {			\
	.kp.symbol_name = sym,			\
	.entry_handler = kr_entry,		\
	.handler = kr_ret,			\
	.data_size = sizeof(struct kr_buf),	\
	.maxactive = 32,			\
}

static struct kretprobe krp_a = KR_INIT(a, "gpu_model_show");
static struct kretprobe krp_b = KR_INIT(b, "_gpu_model_show");

static int kr_a_ok, kr_b_ok;

static int __init gs_init(void)
{
	if (register_kprobe(&kp_boot)) {
		kln = (kln_t)NULL;
	} else {
		kln = (kln_t)kp_boot.addr;
		unregister_kprobe(&kp_boot);
	}
	if (!kln)
		return -ENOENT;

	/* 1) 属性 show */
	gpu_attr = (struct device_attribute *)kln("dev_attr_gpu_model");
	if (gpu_attr) {
		orig_show = gpu_attr->show;
		gpu_attr->show = fake_show;
		pr_info("gpu_spoof: patched dev_attr_gpu_model.show\n");
	} else {
		pr_info("gpu_spoof: dev_attr_gpu_model not found\n");
	}

	/* 2) kretprobe 兜底 */
	kr_a_ok = (register_kretprobe(&krp_a) == 0);
	kr_b_ok = (register_kretprobe(&krp_b) == 0);
	pr_info("gpu_spoof: kretprobe gpu_model_show=%d _gpu_model_show=%d\n",
		kr_a_ok, kr_b_ok);

	pr_info("gpu_spoof: active, fake=[%s]\n", gpu_name);
	module_hide();
	return 0;
}

static void __exit gs_exit(void)
{
	if (kr_a_ok)
		unregister_kretprobe(&krp_a);
	if (kr_b_ok)
		unregister_kretprobe(&krp_b);
	if (gpu_attr && orig_show)
		gpu_attr->show = orig_show;
}

module_init(gs_init);
module_exit(gs_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("gpu_spoof: fake kgsl gpu_model");
