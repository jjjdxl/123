// SPDX-License-Identifier: GPL-2.0
/*
 * cpuinfo_own.c - 自研版 /proc/cpuinfo 伪装（替换样本的 cpuinfo_spoof.ko）
 *
 * 做法：kretprobe seq_open
 *   - entry: 取 regs->regs[0] 的 struct file，比对 dentry 名字是否 "cpuinfo"
 *   - return: 把 seq_file->op 换成我们自己的 seq_operations
 * 优点：不写 rodata、不依赖 kallsyms 数据符号，卸载可还原
 *
 * 输出内容 = 真机 Kirin 9000s（Mate 60 Pro）：
 *   cpu0-3 : 0x41 / 0xd46 / variant 1 / rev 1   (Cortex-A510)
 *   cpu4-6 : 0x48 / 0xd42 / variant 2 / rev 2   (Taishan V120)
 *   cpu7   : 0x48 / 0xd02 / variant 2 / rev 2   (Taishan V120)
 *   BogoMIPS 3.84
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/kobject.h>
#include <linux/sysfs.h>
#include <linux/seq_file.h>
#include <linux/fs.h>
#include <linux/dcache.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/err.h>

#define MAX_TEXT 8192

static int cores = 8;
module_param(cores, int, 0444);

static unsigned int n_a = 4, n_b = 3;
module_param(n_a, uint, 0444);
module_param(n_b, uint, 0444);

static unsigned int impl_a = 0x41, impl_b = 0x48, impl_c = 0x48;
module_param(impl_a, uint, 0444);
module_param(impl_b, uint, 0444);
module_param(impl_c, uint, 0444);

static unsigned int part_a = 0xd46, part_b = 0xd42, part_c = 0xd02;
module_param(part_a, uint, 0444);
module_param(part_b, uint, 0444);
module_param(part_c, uint, 0444);

static unsigned int var_a = 0x1, var_b = 0x2, var_c = 0x2;
module_param(var_a, uint, 0444);
module_param(var_b, uint, 0444);
module_param(var_c, uint, 0444);

static unsigned int rev_a = 1, rev_b = 2, rev_c = 2;
module_param(rev_a, uint, 0444);
module_param(rev_b, uint, 0444);
module_param(rev_c, uint, 0444);

static char *hardware = "HiSilicon Kirin 9000s";
module_param(hardware, charp, 0444);

static char *features =
	"fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid "
	"asimdrdm jscvt fcma lrcpc dcpop sha3 sm3 sm4 asimddp sha512 sve asimdfhm "
	"dit ilrcpc flagm ssbs sb paca pacg dcpodp flagm2 frint svei8mm i8mm bti";
module_param(features, charp, 0444);

static char *cpuinfo_text;

static void pick(int i, unsigned int *impl, unsigned int *part,
		 unsigned int *var, unsigned int *rev)
{
	if ((unsigned int)i < n_a) {
		*impl = impl_a; *part = part_a; *var = var_a; *rev = rev_a;
	} else if ((unsigned int)i < n_a + n_b) {
		*impl = impl_b; *part = part_b; *var = var_b; *rev = rev_b;
	} else {
		*impl = impl_c; *part = part_c; *var = var_c; *rev = rev_c;
	}
}

static int build_text(void)
{
	int i, n = 0;
	char *p;

	if (cores < 1 || cores > 16)
		return -EINVAL;

	cpuinfo_text = kzalloc(MAX_TEXT, GFP_KERNEL);
	if (!cpuinfo_text)
		return -ENOMEM;
	p = cpuinfo_text;

	/* Hardware 放第一行：UE4 的解析器只认首个 processor 之前的无前缀 Hardware */
	n += scnprintf(p + n, MAX_TEXT - n, "Hardware\t: %s\n", hardware);

	for (i = 0; i < cores; i++) {
		unsigned int impl, part, var, rev;

		pick(i, &impl, &part, &var, &rev);
		if (i == 0)
			n += scnprintf(p + n, MAX_TEXT - n,
				       "Processor\t: AArch64 Processor rev %u (aarch64)\n", rev);
		n += scnprintf(p + n, MAX_TEXT - n, "processor\t: %d\n", i);
		n += scnprintf(p + n, MAX_TEXT - n, "BogoMIPS\t: 3.84\n");
		n += scnprintf(p + n, MAX_TEXT - n, "Features\t: %s\n", features);
		n += scnprintf(p + n, MAX_TEXT - n, "CPU implementer\t: 0x%02x\n", impl);
		n += scnprintf(p + n, MAX_TEXT - n, "CPU architecture: 8\n");
		n += scnprintf(p + n, MAX_TEXT - n, "CPU variant\t: 0x%x\n", var);
		n += scnprintf(p + n, MAX_TEXT - n, "CPU part\t: 0x%x\n", part);
		n += scnprintf(p + n, MAX_TEXT - n, "CPU revision\t: %u\n", rev);
		n += scnprintf(p + n, MAX_TEXT - n, "CPU physical\t: %d\n\n", i);
		if (n >= MAX_TEXT - 256)
			break;
	}
	return 0;
}

/* ---- 假 seq_operations ---- */
static void *own_start(struct seq_file *m, loff_t *pos)
{
	return *pos == 0 ? (void *)1 : NULL;
}

static void *own_next(struct seq_file *m, void *v, loff_t *pos)
{
	++*pos;
	return NULL;
}

static void own_stop(struct seq_file *m, void *v) { }

static int own_show(struct seq_file *m, void *v)
{
	seq_puts(m, cpuinfo_text);
	return 0;
}

static const struct seq_operations own_ops = {
	.start = own_start,
	.next = own_next,
	.stop = own_stop,
	.show = own_show,
};

struct seq_data {
	struct file *file;
};

/* true: 目标符号是 cpuinfo_open(inode, file) —— file 在 regs[1]
 * false: 目标符号是 seq_open(file, ops)          —— file 在 regs[0] */
static bool use_cpuinfo_open = true;

static int kret_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct file *f = (struct file *)regs->regs[use_cpuinfo_open ? 1 : 0];
	const char *name;

	if (!f || !f->f_path.dentry)
		return 1;
	name = f->f_path.dentry->d_name.name;
	if (!name || strcmp(name, "cpuinfo"))
		return 1;

	((struct seq_data *)ri->data)->file = f;
	return 0;
}

static int kret_handler(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct file *f = ((struct seq_data *)ri->data)->file;

	if (IS_ERR_OR_NULL(f) || !f->private_data)
		return 0;
	((struct seq_file *)f->private_data)->op = &own_ops;
	return 0;
}

static struct kretprobe krp = {
	.kp.symbol_name = "cpuinfo_open",
	.entry_handler = kret_entry,
	.handler = kret_handler,
	.data_size = sizeof(struct seq_data),
	.maxactive = 32,
};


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

static int __init cio_init(void)
{
	int ret;

	ret = build_text();
	if (ret)
		return ret;

	krp.kp.symbol_name = "cpuinfo_open";
	use_cpuinfo_open = true;
	ret = register_kretprobe(&krp);
	if (ret) {
		pr_warn("cpuinfo_own: cpuinfo_open hook failed (%d), try seq_open\n", ret);
		krp.kp.symbol_name = "seq_open";
		use_cpuinfo_open = false;
		ret = register_kretprobe(&krp);
	}
	if (ret) {
		kfree(cpuinfo_text);
		cpuinfo_text = NULL;
		pr_err("cpuinfo_own: register_kretprobe failed %d\n", ret);
		return ret;
	}
	pr_info("cpuinfo_own: hooked %s, %d cores\n", krp.kp.symbol_name, cores);
	module_hide();
	return 0;
}

static void __exit cio_exit(void)
{
	unregister_kretprobe(&krp);
	kfree(cpuinfo_text);
	cpuinfo_text = NULL;
}

module_init(cio_init);
module_exit(cio_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("cpuinfo_own: fake /proc/cpuinfo (self-developed)");
