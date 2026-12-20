// SPDX-License-Identifier: GPL-2.0
/*
 * cpu_freq_spoof.c - 只改 cpufreq 能力值 (MTK 5.10 / CFI-safe)
 *
 * 直接调用导出的 cpufreq_cpu_get / cpufreq_cpu_put（有 __ksymtab），
 * 不再通过 kallsyms_lookup_name 取函数指针（间接调用会被 CFI 拦）。
 *
 * 默认 Kirin 9000s: 1.53 / 2.15 / 2.62 GHz，4+3+1 核。
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kobject.h>
#include <linux/sysfs.h>
#include <linux/cpufreq.h>
#include <linux/err.h>

static int cores = 8;
module_param(cores, int, 0444);
MODULE_PARM_DESC(cores, "cpu count to patch (default 8)");

static unsigned int n_a = 4;
module_param(n_a, uint, 0444);
static unsigned int n_b = 3;
module_param(n_b, uint, 0444);

static unsigned int max_a = 1530000;
module_param(max_a, uint, 0444);
static unsigned int max_b = 2150000;
module_param(max_b, uint, 0444);
static unsigned int max_c = 2620000;
module_param(max_c, uint, 0444);
static unsigned int min_freq = 0;
module_param(min_freq, uint, 0444);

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
	int i, patched = 0;

	if (cores < 1 || cores > 32)
		return -EINVAL;

	for (i = 0; i < cores; i++) {
		struct cpufreq_policy *p = cpufreq_cpu_get(i);
		unsigned int f = freq_for(i);

		if (!p)
			continue;
		p->cpuinfo.max_freq = f;
		if (min_freq)
			p->cpuinfo.min_freq = min_freq;
		cpufreq_cpu_put(p);
		patched++;
	}

	pr_info("cpu_freq_spoof: patched %d policies (a=%u b=%u c=%u kHz)\n",
		patched, max_a, max_b, max_c);
	module_hide();
	return patched ? 0 : -ENOENT;
}

static void __exit cfs_exit(void)
{
}

module_init(cfs_init);
module_exit(cfs_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("cpu_freq_spoof: fake cpufreq cpuinfo_max_freq (MTK)");
