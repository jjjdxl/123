// SPDX-License-Identifier: GPL-2.0
/*
 * cpu_freq_spoof.c - 只改 cpufreq 能力值的极简内核模块
 *
 * 目标：让 /sys/devices/system/cpu/cpufreq/policyN/cpuinfo_max_freq 报出
 *       目标 SoC 的频率（默认 Kirin 9000s: 1.53 / 2.15 / 2.62 GHz），
 *       而不是本机的 3.63 / 4.61 GHz。
 *
 * 设计取舍：
 *   - 不碰 /proc/cpuinfo（那份已经由 cpuinfo_spoof.ko 处理）
 *   - 不用 kprobe hook，只改数据（policy->cpuinfo.max_freq）
 *   - 符号全部走 kallsyms，避免 GKI 导出符号限制
 *
 * 用法：
 *   insmod cpu_freq_spoof.ko
 *   insmod cpu_freq_spoof.ko cores=8 max_a=1530000 max_b=2150000 max_c=2620000
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/kobject.h>
#include <linux/sysfs.h>
#include <linux/cpufreq.h>
#include <linux/err.h>
#include <linux/slab.h>

/* ---- 默认值：Kirin 9000s ---- */
static int cores = 8;
module_param(cores, int, 0444);
MODULE_PARM_DESC(cores, "cpu count to patch (default 8)");

static unsigned int n_a = 4;	/* cpu0..3  */
module_param(n_a, uint, 0444);
MODULE_PARM_DESC(n_a, "how many leading cores use max_a");

static unsigned int n_b = 3;	/* 接着 3 个 */
module_param(n_b, uint, 0444);
MODULE_PARM_DESC(n_b, "how many following cores use max_b");

static unsigned int max_a = 1530000;
module_param(max_a, uint, 0444);
MODULE_PARM_DESC(max_a, "cpuinfo_max_freq for cluster A (kHz)");

static unsigned int max_b = 2150000;
module_param(max_b, uint, 0444);
MODULE_PARM_DESC(max_b, "cpuinfo_max_freq for cluster B (kHz)");

static unsigned int max_c = 2620000;
module_param(max_c, uint, 0444);
MODULE_PARM_DESC(max_c, "cpuinfo_max_freq for the remaining cores (kHz)");

static unsigned int min_freq = 0;	/* 0 = 不改 */
module_param(min_freq, uint, 0444);
MODULE_PARM_DESC(min_freq, "cpuinfo_min_freq (kHz), 0 = leave alone");

/* ---- kallsyms 引导（5.7+ 不再导出） ---- */
typedef unsigned long (*kln_t)(const char *name);
static kln_t kln;

static struct kprobe kp_boot = {
	.symbol_name = "kallsyms_lookup_name",
};

static int boot_kln(void)
{
	int ret = register_kprobe(&kp_boot);

	if (kp_boot.addr) {
		kln = (kln_t)kp_boot.addr;
		unregister_kprobe(&kp_boot);
		return 0;
	}
	unregister_kprobe(&kp_boot);
	pr_err("cpu_freq_spoof: kallsyms bootstrap failed (%d)\n", ret);
	return -ENOENT;
}

static unsigned int freq_for(int cpu)
{
	if ((unsigned int)cpu < n_a)
		return max_a;
	if ((unsigned int)cpu < n_a + n_b)
		return max_b;
	return max_c;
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

static int __init cfs_init(void)
{
	struct cpufreq_policy *(*get)(unsigned int cpu);
	void (*put)(struct cpufreq_policy *policy);
	int i, patched = 0;

	if (boot_kln())
		return -ENOENT;

	get = (void *)kln("cpufreq_cpu_get");
	put = (void *)kln("cpufreq_cpu_put");
	if (!get || !put) {
		pr_err("cpu_freq_spoof: cpufreq symbols not found\n");
		return -ENOENT;
	}

	if (cores < 1 || cores > 32)
		return -EINVAL;

	for (i = 0; i < cores; i++) {
		struct cpufreq_policy *p = get(i);
		unsigned int f = freq_for(i);

		if (IS_ERR_OR_NULL(p))
			continue;
		p->cpuinfo.max_freq = f;
		if (min_freq)
			p->cpuinfo.min_freq = min_freq;
		put(p);
		patched++;
	}

	pr_info("cpu_freq_spoof: patched %d policies (a=%u b=%u c=%u kHz)\n",
		patched, max_a, max_b, max_c);
	module_hide();
	return 0;
}

static void __exit cfs_exit(void)
{
	pr_info("cpu_freq_spoof: unloaded (values stay until policy re-init/reboot)\n");
}

module_init(cfs_init);
module_exit(cfs_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("cpu_freq_spoof: fake cpufreq cpuinfo_max_freq");
MODULE_VERSION("1.0");
