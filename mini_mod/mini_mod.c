// 最小对照模块：只初始化/退出，不引用任何外部符号
#include <linux/module.h>
#include <linux/kernel.h>

static int __init mini_init(void)
{
	pr_info("mini_mod: hello\n");
	return 0;
}

static void __exit mini_exit(void)
{
	pr_info("mini_mod: bye\n");
}

module_init(mini_init);
module_exit(mini_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("minimal load test");
MODULE_VERSION("1.0");
