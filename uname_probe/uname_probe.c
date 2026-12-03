// SPDX-License-Identifier: GPL-2.0
/*
 * uname_probe.c - 探测内核里的 my_uname 布局，决定怎么改 uname()
 * 只读，不改任何东西。
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/string.h>
#include <linux/utsname.h>

typedef unsigned long (*kln_t)(const char *name);
static kln_t kln;
static struct kprobe kp_boot = { .symbol_name = "kallsyms_lookup_name" };

static int __init up_init(void)
{
	void *p;
	int i;
	const char *s;

	if (register_kprobe(&kp_boot)) {
		kln = (kln_t)NULL;
	} else {
		kln = (kln_t)kp_boot.addr;
		unregister_kprobe(&kp_boot);
	}
	if (!kln)
		return -ENOENT;

	p = (void *)kln("my_uname");
	pr_info("uname_probe: my_uname @ %px  (sizeof new_utsname=%zu)\n",
		p, sizeof(struct new_utsname));
	if (!p)
		return -ENOENT;

	/* 按 struct new_utsname 的字段边界打印，看是不是这个布局 */
	pr_info("uname_probe: [0..64]   sysname  = \"%s\"\n", (char *)p);
	pr_info("uname_probe: [65..129] nodename = \"%s\"\n", (char *)p + 65);
	pr_info("uname_probe: [130..194] release = \"%s\"\n", (char *)p + 130);
	pr_info("uname_probe: [195..259] version = \"%s\"\n", (char *)p + 195);
	pr_info("uname_probe: [260..324] machine = \"%s\"\n", (char *)p + 260);

	pr_info("uname_probe: raw hexdump (first 200 bytes):\n");
	for (i = 0; i < 200; i += 32) {
		pr_info("uname_probe: %3d: %*phN\n", i, 32, (u8 *)p + i);
	}

	/* 对照：init_uts_ns 的字段（我们已改过的值） */
	s = (const char *)kln("init_uts_ns");
	if (s)
		pr_info("uname_probe: init_uts_ns.release = \"%s\"\n", s + 130);
	return 0;
}

static void __exit up_exit(void) { }

module_init(up_init);
module_exit(up_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("uname_probe: inspect my_uname layout");
