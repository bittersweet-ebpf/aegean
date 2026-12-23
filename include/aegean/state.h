/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Aegean state storage & cross-domain IPC contract (provided by aegean.ko):
 *  - Named persistent mmap-able memory (aegean_mem_*)
 *  - Softirq-safe per-CPU slab (aegean_slab_*)
 *  - Bidirectional zero-copy lockless ringbuf (aegean_rb_*)
 *  - Generic object local storage with auto-cleanup (aegean_obj_storage_*)
 *  - Kernel & user stack trace helpers (aegean_stack_trace_*)
 */
#ifndef _AEGEAN_STATE_H_
#define _AEGEAN_STATE_H_

#include "abi.h"

/* ==================== 1. Named persistent memory (mmap-able) ==================== */

void *aegean_mem_acquire(const char *name, size_t size, u32 layout_ver,
			 bool *reused);
void  aegean_mem_put(void *addr);
int   aegean_mem_destroy(const char *name);

/* ==================== 2. Softirq-safe per-CPU slab ==================== */

struct aegean_slab;

struct aegean_slab *aegean_slab_create(const char *name, size_t obj_size,
				       u32 max_objs, u32 pcpu_cache);
void *aegean_slab_alloc(struct aegean_slab *slab);
void  aegean_slab_free(struct aegean_slab *slab, void *obj);
void  aegean_slab_destroy(struct aegean_slab *slab);

/* ==================== 3. Bidirectional zero-copy RingBuf ==================== */

#define AEGEAN_RB_F_AUTO_WAKEUP		0x00U
#define AEGEAN_RB_F_FORCE_WAKEUP	0x01U
#define AEGEAN_RB_F_NO_WAKEUP		0x02U

struct aegean_ringbuf;

struct aegean_ringbuf *aegean_rb_create(const char *name, u32 data_size,
					u32 direction);
int  aegean_rb_submit(struct aegean_ringbuf *rb, const void *data, u32 len,
		      u32 flags);
typedef void (*aegean_rb_consume_fn)(const void *data, u32 len, void *ctx);
int  aegean_rb_consume(struct aegean_ringbuf *rb, aegean_rb_consume_fn fn,
		       void *ctx, u32 max_records);
void aegean_rb_destroy(struct aegean_ringbuf *rb);

/* ==================== 4. Generic object local storage ==================== */

enum aegean_obj_type {
	AEGEAN_OBJ_TASK = 1,
	AEGEAN_OBJ_SK = 2,
	AEGEAN_OBJ_INODE = 3,
	AEGEAN_OBJ_CGRP = 4,
	AEGEAN_OBJ_TYPE_MAX = 5,
};

struct aegean_obj_storage;
typedef void (*aegean_obj_dtor_fn)(void *val, void *priv);

struct aegean_obj_storage *
aegean_obj_storage_create(const char *name, enum aegean_obj_type type,
			  size_t value_size, u32 max_entries,
			  aegean_obj_dtor_fn dtor, void *dtor_priv);
void *aegean_obj_storage_get(struct aegean_obj_storage *st,
			     const void *obj_ptr, bool create);
int   aegean_obj_storage_del(struct aegean_obj_storage *st,
			     const void *obj_ptr);
void  aegean_obj_storage_destroy(struct aegean_obj_storage *st);

/* ==================== 5. Stack trace helpers ==================== */

u32 aegean_stack_trace_kernel(unsigned long *entries, u32 max_entries, u32 skip);
u32 aegean_stack_trace_user(unsigned long *entries, u32 max_entries);

#endif /* _AEGEAN_STATE_H_ */
