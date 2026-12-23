// SPDX-License-Identifier: GPL-2.0
/* Minimal example: UDP SOCK_DGRAM fast reply + 1-to-N emit */
#include <linux/module.h>
#include <linux/percpu.h>
#include <linux/string.h>

#include "aegean/core.h"
#include "aegean/net.h"

static struct aegean_handle *g_h;
static DEFINE_PER_CPU(char[64], g_scratch);

static enum aegean_dgram_act
ex_dgram_rx(struct aegean_dgram_ctx *dctx, const u8 *buf, size_t len,
	    struct aegean_dgram_verdict *verdict, void *priv)
{
	char *out = this_cpu_ptr(g_scratch);

	if (len == 4 && memcmp(buf, "PING", 4) == 0) {
		memcpy(out, "PONG", 4);
		verdict->reply_buf = out;
		verdict->reply_len = 4;
		return AEGEAN_DGRAM_REPLY;
	}
	if (len == 5 && memcmp(buf, "MULTI", 5) == 0) {
		aegean_dgram_emit(dctx, "P1", 2);
		memcpy(out, "P2", 2);
		verdict->reply_buf = out;
		verdict->reply_len = 2;
		return AEGEAN_DGRAM_REPLY;
	}
	return AEGEAN_DGRAM_PASS;
}

static int __init ex_dgram_init(void)
{
	struct aegean_hook_desc d = {
		.slot_name = "ex_udp",
		.type      = AEGEAN_HOOK_SOCK_DGRAM,
		.dgram     = { .port = 11211, .on_rx = ex_dgram_rx },
	};

	g_h = aegean_hook_register(&d);
	return IS_ERR(g_h) ? PTR_ERR(g_h) : 0;
}

static void __exit ex_dgram_exit(void)
{
	aegean_hook_unregister(g_h);
}

module_init(ex_dgram_init);
module_exit(ex_dgram_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Aegean example: UDP dgram reply and 1-to-N emit");
