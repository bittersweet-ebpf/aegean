// SPDX-License-Identifier: GPL-2.0
#define pr_fmt(fmt) "aegean_net: " fmt

#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/module.h>

#include "internal.h"

static int __init aegean_net_mod_init(void)
{
	int err;

	err = aegean_dgram_init();
	if (err)
		return err;

	err = aegean_stream_init();
	if (err)
		goto err_stream;

	err = aegean_sock_ext_init();
	if (err)
		goto err_sock_ext;

	err = aegean_net_pkt_init();
	if (err)
		goto err_net_pkt;

	pr_info("loaded\n");
	return 0;

err_net_pkt:
	aegean_sock_ext_exit();
err_sock_ext:
	aegean_stream_exit();
err_stream:
	aegean_dgram_exit();
	return err;
}

static void __exit aegean_net_mod_exit(void)
{
	aegean_net_pkt_exit();
	aegean_sock_ext_exit();
	aegean_stream_exit();
	aegean_dgram_exit();
	pr_info("unloaded\n");
}

module_init(aegean_net_mod_init);
module_exit(aegean_net_mod_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Aegean Project");
MODULE_DESCRIPTION("Aegean network domain module (dgram, stream, sock_ext, net_pkt)");
MODULE_VERSION("1.0");
