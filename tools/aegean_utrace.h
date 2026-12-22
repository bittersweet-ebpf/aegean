/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Zero-copy userspace native tracing trampoline header.
 *
 * Allows instrumented user binaries to emit trace events directly into an
 * mmap'd Aegean U2K ringbuf (or shared aegean_mem region) in nanoseconds with
 * zero kernel traps and zero BPF VM overhead.
 */
#ifndef _AEGEAN_UTRACE_H_
#define _AEGEAN_UTRACE_H_

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#include "../include/aegean_uapi.h"

struct aegean_utrace_ring {
	int                   fd;
	size_t                map_size;
	struct aegean_rb_hdr *hdr;
	uint8_t              *data;
	uint32_t              data_size;
	uint32_t              mask;
};

static inline int aegean_utrace_open(struct aegean_utrace_ring *r,
				     const char *rb_name)
{
	struct aegean_ctl_open_rb req;
	int ctl_fd;
	void *mem;
	long page_sz = sysconf(_SC_PAGESIZE);

	memset(r, 0, sizeof(*r));
	r->fd = -1;
	memset(&req, 0, sizeof(req));
	strncpy(req.name, rb_name, sizeof(req.name) - 1);

	ctl_fd = open(AEGEAN_CTL_DEV_PATH, O_RDWR);
	if (ctl_fd < 0)
		return -errno;
	if (ioctl(ctl_fd, AEGEAN_CTL_OPEN_RINGBUF, &req) < 0) {
		int e = -errno;
		close(ctl_fd);
		return e;
	}
	close(ctl_fd);

	mem = mmap(NULL, (size_t)req.map_size, PROT_READ | PROT_WRITE,
		   MAP_SHARED, req.fd, 0);
	if (mem == MAP_FAILED) {
		int e = -errno;
		close(req.fd);
		return e;
	}

	r->fd        = req.fd;
	r->map_size  = (size_t)req.map_size;
	r->hdr       = (struct aegean_rb_hdr *)mem;
	r->data      = (uint8_t *)mem + (size_t)page_sz;
	r->data_size = (uint32_t)req.data_size;
	r->mask      = (uint32_t)(req.data_size - 1);
	return 0;
}

static inline int aegean_utrace_emit(struct aegean_utrace_ring *r,
				     const void *payload, uint32_t len)
{
	uint64_t prod = r->hdr->prod_pos;
	uint64_t cons = __atomic_load_n(&r->hdr->cons_pos, __ATOMIC_ACQUIRE);
	uint32_t rec_sz = (uint32_t)((8U + len + 7U) & ~7U);
	uint32_t off = (uint32_t)(prod & r->mask);
	uint32_t rem = r->data_size - off;
	struct aegean_rb_rec_hdr *rh;

	if (rem < rec_sz) {
		if ((prod - cons) + rem + rec_sz > r->data_size)
			return -ENOSPC;
		rh = (struct aegean_rb_rec_hdr *)(r->data + off);
		rh->len   = rem - 8U;
		rh->flags = AEGEAN_RB_REC_PAD;
		prod += rem;
		off = 0;
	} else {
		if ((prod - cons) + rec_sz > r->data_size)
			return -ENOSPC;
	}

	rh = (struct aegean_rb_rec_hdr *)(r->data + off);
	rh->len   = len;
	rh->flags = 0;
	memcpy(rh + 1, payload, len);
	__atomic_store_n(&r->hdr->prod_pos, prod + rec_sz, __ATOMIC_RELEASE);
	return 0;
}

static inline void aegean_utrace_close(struct aegean_utrace_ring *r)
{
	if (r->hdr)
		munmap(r->hdr, r->map_size);
	if (r->fd >= 0)
		close(r->fd);
	r->hdr = NULL;
	r->fd  = -1;
}

#endif /* _AEGEAN_UTRACE_H_ */
