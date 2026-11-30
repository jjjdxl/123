// 对照变体：无模块参数、无 printk，只保留最小导入（register_kprobe + kallsyms）
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/cpufreq.h>
#include <linux/err.h>

typedef unsigned long (*kln_t)(const char *name);

static struct kprobe kp_boot = { .symbol_name = "kallsyms_lookup_name" };

static int __init cfn_init(void)
{
	kln_t kln;
	struct cpufreq_policy *(*get)(unsigned int);
	void (*put)(struct cpufreq_policy *);
	int i;

	if (!register_kprobe(&kp_boot)) {
		kln = (kln_t)kp_boot.addr;
		unregister_kprobe(&kp_boot);
	} else {
		kln = (kln_t)NULL;
	}
	if (!kln)
		return -ENOENT;

	get = (void *)kln("cpufreq_cpu_get");
	put = (void *)kln("cpufreq_cpu_put");
	if (!get || !put)
		return -ENOENT;

	for (i = 0; i < 8; i++) {
		struct cpufreq_policy *p = get(i);

		if (IS_ERR_OR_NULL(p))
			continue;
		p->cpuinfo.max_freq = (i < 4) ? 1530000 : ((i < 7) ? 2150000 : 2620000);
		put(p);
	}
	return 0;
}

static void __exit cfn_exit(void) { }

module_init(cfn_init);
module_exit(cfn_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("cpu freq spoof noparam");
