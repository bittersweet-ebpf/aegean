/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/*
 * Aegean userspace/kernel shared UAPI contract.
 *
 * Used by /dev/aegean_ctl ioctls, zero-copy mmap'd aegean_mem regions,
 * and bidirectional lockless aegean_ringbuf rings.
 */
#ifndef _AEGEAN_UAPI_H_
#define _AEGEAN_UAPI_H_

#ifdef __KERNEL__
#include <linux/ioctl.h>
#include <linux/types.h>
#else
#include <stdint.h>
#include <sys/ioctl.h>
typedef uint8_t  __u8;
typedef uint16_t __u16;
typedef uint32_t __u32;
typedef uint64_t __u64;
typedef int32_t  __s32;
typedef int64_t  __s64;
#endif

#define AEGEAN_UAPI_VERSION		1
#define AEGEAN_UAPI_NAME_MAX		64
#define AEGEAN_CTL_DEV_PATH		"/dev/aegean_ctl"

/* ==================== RingBuf shared memory layout ==================== */

#define AEGEAN_RB_MAGIC			0xAE6E0101U
#define AEGEAN_RB_VERSION		1U

#define AEGEAN_RB_K2U			1U	/* Kernel producer -> User consumer */
#define AEGEAN_RB_U2K			2U	/* User producer -> Kernel consumer */

/* Record header flags */
#define AEGEAN_RB_REC_PAD		0x01U	/* Wrap-around padding record (skip) */

/*
 * Header page (PAGE_SIZE bytes) at offset 0 of mmap'd ringbuf.
 * Producer and consumer positions live on separate 64-byte cachelines.
 */
struct aegean_rb_hdr {
	/* Cacheline 0: immutable metadata */
	__u32 magic;
	__u32 version;
	__u32 data_size;		/* Power-of-2 ring data size in bytes */
	__u32 mask;			/* data_size - 1 */
	__u32 direction;		/* AEGEAN_RB_K2U or AEGEAN_RB_U2K */
	__u32 flags;
	__u8  _pad0[40];

	/* Cacheline 1: producer state */
	__u64 prod_pos;			/* Monotonic byte offset (release store) */
	__u64 drops;			/* Dropped records due to ring full */
	__u8  _pad1[48];

	/* Cacheline 2: consumer state */
	__u64 cons_pos;			/* Monotonic byte offset (release store) */
	__u8  _pad2[56];
};

/* Precedes every payload in the ring data area (total size 8-byte aligned) */
struct aegean_rb_rec_hdr {
	__u32 len;			/* Payload length in bytes */
	__u32 flags;			/* 0 = data record, AEGEAN_RB_REC_PAD = pad */
};

/* ==================== /dev/aegean_ctl ioctl structs ==================== */

struct aegean_ctl_info {
	__u32 api_version;
	__u32 active_slots;
	__u32 active_mems;
	__u32 active_slabs;
	__u32 active_ringbufs;
	__u32 active_obj_storages;
	__u32 active_links;
	__u32 active_ctl_handlers;
	__u32 active_iters;
	__u32 _reserved;
};

struct aegean_ctl_slot_info {
	char  name[AEGEAN_UAPI_NAME_MAX];
	__u32 type;
	__u16 port;
	__u16 chain_len;
	__u64 calls;
	__u64 swaps;
};

struct aegean_ctl_list_slots {
	__u32 max_slots;		/* In: capacity of slots_ptr array */
	__u32 count;			/* Out: number of entries written */
	__u64 slots_ptr;		/* In: userspace ptr to aegean_ctl_slot_info[] */
};

struct aegean_ctl_slot_target {
	char  slot_name[AEGEAN_UAPI_NAME_MAX];
	char  entry_name[AEGEAN_UAPI_NAME_MAX];	/* Empty -> default slot_name */
	__s32 fd;				/* Out for BIND_LINK: anon FD */
	__u32 flags;
};

struct aegean_ctl_open_mem {
	char  name[AEGEAN_UAPI_NAME_MAX];
	__s32 fd;			/* Out: mmap-able anon FD */
	__u32 layout_ver;		/* Out: region layout_ver */
	__u64 size;			/* Out: logical byte size */
	__u64 map_size;			/* Out: page-aligned mmap size */
};

struct aegean_ctl_open_rb {
	char  name[AEGEAN_UAPI_NAME_MAX];
	__s32 fd;			/* Out: mmap + poll/epoll anon FD */
	__u32 direction;		/* Out: AEGEAN_RB_K2U or AEGEAN_RB_U2K */
	__u64 data_size;		/* Out: ring data bytes */
	__u64 map_size;			/* Out: PAGE_SIZE + data_size */
};

struct aegean_ctl_call {
	char  name[AEGEAN_UAPI_NAME_MAX];
	__u64 in_ptr;			/* In: optional userspace input buffer */
	__u32 in_len;			/* In: input bytes (<= 65536) */
	__u32 out_len;			/* In: out_ptr cap; Out: bytes written */
	__u64 out_ptr;			/* In: optional userspace output buffer */
	__s32 retval;			/* Out: handler return value */
	__u32 flags;
};

#define AEGEAN_CTL_MAGIC		'A'

#define AEGEAN_CTL_GET_INFO		_IOR(AEGEAN_CTL_MAGIC,  0x01, struct aegean_ctl_info)
#define AEGEAN_CTL_LIST_SLOTS		_IOWR(AEGEAN_CTL_MAGIC, 0x02, struct aegean_ctl_list_slots)
#define AEGEAN_CTL_DETACH_SLOT		_IOW(AEGEAN_CTL_MAGIC,  0x03, struct aegean_ctl_slot_target)
#define AEGEAN_CTL_BIND_LINK		_IOWR(AEGEAN_CTL_MAGIC, 0x04, struct aegean_ctl_slot_target)
#define AEGEAN_CTL_OPEN_MEM		_IOWR(AEGEAN_CTL_MAGIC, 0x05, struct aegean_ctl_open_mem)
#define AEGEAN_CTL_OPEN_RINGBUF		_IOWR(AEGEAN_CTL_MAGIC, 0x06, struct aegean_ctl_open_rb)
#define AEGEAN_CTL_CALL			_IOWR(AEGEAN_CTL_MAGIC, 0x07, struct aegean_ctl_call)

/* RingBuf FD ioctls */
#define AEGEAN_RB_NOTIFY		_IO(AEGEAN_CTL_MAGIC,   0x20)

#endif /* _AEGEAN_UAPI_H_ */
