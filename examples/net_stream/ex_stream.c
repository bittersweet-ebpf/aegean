// SPDX-License-Identifier: GPL-2.0
/* Minimal example: TCP SOCK_STREAM lossless peek, reply & on_close */
#include <linux/module.h>
#include <linux/percpu.h>
#include <linux/string.h>

#include "aegean/core.h"
#include "aegean/net.h"

static struct aegean_handle *g_h;
static DEFINE_PER_CPU(char[64], g_reply);

static enum aegean_stream_act
ex_stream_rx(struct aegean_stream_ctx *sctx, const u8 *buf, size_t len,
	     struct aegean_stream_verdict *verdict, void *priv)
{
	const u8 *nl = memchr(buf, '\n', len);
	size_t line_len;

	if (!nl)
		return (len >= 8192) ? AEGEAN_STREAM_PASSTHROUGH :
				       AEGEAN_STREAM_NEED_MORE;

	line_len = (size_t)(nl - buf) + 1;
	if (line_len == 5 && memcmp(buf, "PING\n", 5) == 0) {
		char *out = this_cpu_ptr(g_reply);

		memcpy(out, "PONG\n", 5);
		verdict->consume_len = line_len;
		verdict->reply_buf   = out;
		verdict->reply_len   = 5;
		return AEGEAN_STREAM_CONSUME_REPLY;
	}
	return AEGEAN_STREAM_PASSTHROUGH;
}

static void ex_stream_close(struct aegean_stream_ctx *sctx, void *priv)
{
	sctx->conn_priv = NULL;
}

static int __init ex_stream_init(void)
{
	struct aegean_hook_desc d = {
		.slot_name = "ex_tcp",
		.type      = AEGEAN_HOOK_SOCK_STREAM,
		.stream    = {
			.port     = 11211,
			.on_rx    = ex_stream_rx,
			.on_close = ex_stream_close,
		},
	};

	g_h = aegean_hook_register(&d);
	return IS_ERR(g_h) ? PTR_ERR(g_h) : 0;
}

static void __exit ex_stream_exit(void)
{
	aegean_hook_unregister(g_h);
}

module_init(ex_stream_init);
module_exit(ex_stream_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Aegean example: TCP stream peek and reply");
