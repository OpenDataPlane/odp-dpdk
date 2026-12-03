/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2017-2018 Linaro Limited
 * Copyright (c) 2021-2026 Nokia
 */

#include <odp_posix_extensions.h>

#include <odp/api/debug.h>
#include <odp/api/shared_memory.h>
#include <odp/api/spinlock.h>

#include <odp/api/plat/strong_types.h>

#include <odp_config_internal.h>
#include <odp_debug_internal.h>
#include <odp_global_data.h>
#include <odp_macros_internal.h>
#include <odp_shm_internal.h>
#include <odp_string_internal.h>

#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <inttypes.h>

#include <rte_config.h>
#include <rte_eal.h>
#include <rte_errno.h>
#include <rte_lcore.h>
#include <rte_memory.h>
#include <rte_memzone.h>

/* Supported ODP_SHM_* flags */
#define SUPPORTED_SHM_FLAGS (ODP_SHM_EXPORT | ODP_SHM_HP | ODP_SHM_SINGLE_VA)

#define SHM_MAX_ALIGN (0x80000000)
#define SHM_BLOCK_NAME "%" PRIu64 "-%d-%s"

ODP_STATIC_ASSERT(ODP_SHM_NAME_LEN >= RTE_MEMZONE_NAMESIZE,
		  "ODP_SHM_NAME_LEN < RTE_MEMZONE_NAMESIZE");

typedef enum {
	SHM_TYPE_LOCAL = 0,
	SHM_TYPE_REMOTE
} shm_type_t;

/**
 * Memory zone descriptor
 *
 * This struct is stored inside DPDK memzone to make it available for
 * odp_shm_import().
 */
typedef struct {
	/* User requested SHM size */
	uint64_t size;
	/* Shared memory flags */
	uint32_t flags;
} shm_zone_t;

/**
 * Memory block descriptor
 */
typedef struct {
	/* DPDK memzone. If != NULL, the shm block is interpreted as reserved. */
	const struct rte_memzone *mz;
	/* User requested SHM size */
	uint64_t size;
	/* Memory block type */
	shm_type_t type;
	/* Memory block name */
	char name[ODP_SHM_NAME_LEN];

} shm_block_t;

/**
 * Table of blocks describing allocated shared memory. This table is visible to
 * every ODP thread (linux process or pthreads). It is allocated shared at odp
 * init time and is therefore inherited by all.
 */
typedef struct {
	odp_spinlock_t  lock;
	uint32_t num_blocks;
	uint32_t max_blocks;
	shm_block_t block[];
} shm_table_t;

static shm_table_t *shm_tbl;

static size_t shm_tbl_size(uint32_t num_blocks)
{
	return sizeof(shm_table_t) + num_blocks * sizeof(shm_block_t);
}

/**
 * Check if DPDK memzone name has been used already
 */
static odp_bool_t mz_name_used(const char *name)
{
	for (uint32_t idx = 0; idx < shm_tbl->num_blocks; idx++) {
		if (shm_tbl->block[idx].mz &&
		    strncmp(name, shm_tbl->block[idx].mz->name,
			    RTE_MEMZONE_NAMESIZE) == 0)
			return 1;
	}
	return 0;
}

/**
 * Convert ODP shm name into unique DPDK memzone name
 */
static void name_to_mz_name(const char *name, char *mz_name)
{
	int i = 0;

	/* Use pid and counter to make name unique */
	do {
		snprintf(mz_name, RTE_MEMZONE_NAMESIZE, SHM_BLOCK_NAME,
			 (odp_instance_t)odp_global_ro.main_pid, i++, name ? name : "");
		mz_name[RTE_MEMZONE_NAMESIZE - 1] = 0;
	} while (mz_name_used(mz_name));
}

/**
 * Return a pointer to shm zone descriptor stored at the end of DPDK memzone
 */
static shm_zone_t *shm_zone(const struct rte_memzone *mz)
{
	return (shm_zone_t *)(uintptr_t)((uint8_t *)mz->addr + mz->len - sizeof(shm_zone_t));
}

static shm_block_t *mz_to_shm_block(const struct rte_memzone *mz)
{
	for (uint32_t i = 0; i < shm_tbl->num_blocks; i++) {
		if (shm_tbl->block[i].mz == mz)
			return &shm_tbl->block[i];
	}
	return NULL;
}

static int find_free_block(void)
{
	for (uint32_t idx = 0; idx < shm_tbl->num_blocks; idx++) {
		if (shm_tbl->block[idx].mz == NULL)
			return idx;
	}
	return -1;
}

static inline uint32_t handle_to_idx(odp_shm_t shm)
{
	return _odp_typeval(shm) - 1;
}

static inline odp_shm_t idx_to_handle(uint32_t idx)
{
	return _odp_cast_scalar(odp_shm_t, idx + 1);
}

static inline odp_bool_t handle_is_valid(odp_shm_t shm)
{
	int idx = handle_to_idx(shm);

	if (idx < 0 || (uint32_t)idx >= shm_tbl->num_blocks ||
	    shm_tbl->block[idx].mz == NULL) {
		_ODP_ERR("Invalid odp_shm_t handle: %" PRIu64 "\n", odp_shm_to_u64(shm));
		return 0;
	}
	return 1;
}

int _odp_shm_init_global(const odp_init_t *init ODP_UNUSED)
{
	void *addr;
	uint32_t num_blocks;

	if ((getpid() != odp_global_ro.main_pid) ||
	    (syscall(SYS_gettid) != getpid())) {
		_ODP_ERR("shm_init_global() must be performed by the main ODP process!\n");
		return -1;
	}

	num_blocks = rte_memzone_max_get();

	/* Allocate space for the internal shared mem block table */
	addr = mmap(NULL, shm_tbl_size(num_blocks), PROT_READ | PROT_WRITE,
		    MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (addr == MAP_FAILED) {
		_ODP_ERR("Unable to mmap the shm block table\n");
		return -1;
	}

	shm_tbl = addr;
	memset(shm_tbl, 0, shm_tbl_size(num_blocks));
	shm_tbl->num_blocks = num_blocks;

	odp_spinlock_init(&shm_tbl->lock);

	return 0;
}

static void count_non_shm_memzone(const struct rte_memzone *mz, void *arg)
{
	uint32_t *num = arg;

	if (mz_to_shm_block(mz) == NULL)
		(*num)++;
}

void _odp_shm_capa_init(void)
{
	uint32_t num_non_shm = 0;
	uint32_t num_reserved;

	/* Memzones reserved directly by DPDK and ODP modules during global init (e.g. crypto
	 * queue pair rings) are not available for SHM blocks. */
	odp_spinlock_lock(&shm_tbl->lock);
	rte_memzone_walk(count_non_shm_memzone, &num_non_shm);
	odp_spinlock_unlock(&shm_tbl->lock);

	num_reserved = CONFIG_INTERNAL_SHM_BLOCKS + num_non_shm;

	if (shm_tbl->num_blocks <= num_reserved) {
		_ODP_WARN("Too few DPDK memzones (%" PRIu32 "), at least %" PRIu32 " required for "
			  "ODP internal usage. Limiting SHM max_blocks to one.\n",
			  shm_tbl->num_blocks, num_reserved + 1);
		shm_tbl->max_blocks = 1;
		return;
	}

	shm_tbl->max_blocks = shm_tbl->num_blocks - num_reserved;
}

int _odp_shm_init_local(void)
{
	return 0;
}

int _odp_shm_term_global(void)
{
	shm_block_t *block;

	if ((getpid() != odp_global_ro.main_pid) ||
	    (syscall(SYS_gettid) != getpid())) {
		_ODP_ERR("shm_term_global() must be performed by the main ODP process!\n");
		return -1;
	}

	/* Cleanup possibly non freed memory (and complain a bit) */
	for (uint32_t idx = 0; idx < shm_tbl->num_blocks; idx++) {
		block = &shm_tbl->block[idx];
		if (block->mz) {
			_ODP_ERR("block '%s' was never freed (cleaning up...)\n", block->name);
			/* Only the creator of memzone can free it */
			if (block->type == SHM_TYPE_LOCAL)
				rte_memzone_free(block->mz);
		}
	}
	/* Free the shared memory block table */
	if (munmap(shm_tbl, shm_tbl_size(shm_tbl->num_blocks)) < 0) {
		_ODP_ERR("Unable to munmap the shm block table\n");
		return -1;
	}
	return 0;
}

int _odp_shm_term_local(void)
{
	return 0;
}

int odp_shm_capability(odp_shm_capability_t *capa)
{
	memset(capa, 0, sizeof(odp_shm_capability_t));

	capa->max_blocks = shm_tbl->max_blocks;
	capa->max_size = 0;
	capa->max_align = SHM_MAX_ALIGN;
	capa->flags = SUPPORTED_SHM_FLAGS;

	if (!rte_eal_has_hugepages())
		capa->flags &= ~ODP_SHM_HP;

	return 0;
}

odp_shm_t odp_shm_reserve(const char *name, uint64_t size, uint64_t align,
			  uint32_t flags)
{
	shm_block_t *block;
	const struct rte_memzone *mz;
	char mz_name[RTE_MEMZONE_NAMESIZE];
	uint32_t mz_flags = RTE_MEMZONE_1GB | RTE_MEMZONE_SIZE_HINT_ONLY;
	int idx;
	uint32_t supported_flgs = SUPPORTED_SHM_FLAGS;

	if (name && strlen(name) + 1 > ODP_SHM_NAME_LEN) {
		_ODP_ERR("SHM name too long (max %d)\n", ODP_SHM_NAME_LEN);
		return ODP_SHM_INVALID;
	}

	if ((flags & ODP_SHM_HP) && !rte_eal_has_hugepages()) {
		_ODP_ERR("ODP_SHM_HP requested but huge pages are not available\n");
		return ODP_SHM_INVALID;
	}

	if (flags & ~supported_flgs) {
		_ODP_ERR("Unsupported SHM flag: %" PRIx32 "\n", flags);
		return ODP_SHM_INVALID;
	}

	if (align > SHM_MAX_ALIGN) {
		_ODP_ERR("Align too large: %" PRIu64 "\n", align);
		return ODP_SHM_INVALID;
	}

	/* DPDK requires alignment to be power of two */
	if (!_ODP_CHECK_IS_POWER2(align))
		align = _ODP_ROUNDUP_POWER2_U32(align);

	odp_spinlock_lock(&shm_tbl->lock);

	idx = find_free_block();
	if (idx < 0) {
		odp_spinlock_unlock(&shm_tbl->lock);
		_ODP_ERR("No free SHM blocks left\n");
		return ODP_SHM_INVALID;
	}
	block = &shm_tbl->block[idx];

	/* DPDK requires unique memzone names */
	name_to_mz_name(name, mz_name);
	/* Reserve extra space for storing shm zone descriptor */
	mz = rte_memzone_reserve_aligned(mz_name, size + sizeof(shm_zone_t),
					 rte_socket_id(), mz_flags, align);
	if (mz == NULL) {
		odp_spinlock_unlock(&shm_tbl->lock);
		_ODP_ERR("Reserving DPDK memzone '%s' failed: %s\n", mz_name,
			 rte_strerror(rte_errno));
		return ODP_SHM_INVALID;
	}

	block->mz = mz;

	if (name == NULL)
		block->name[0] = 0;
	else
		_odp_strcpy(block->name, name, ODP_SHM_NAME_LEN);

	block->type = SHM_TYPE_LOCAL;
	block->size = size;

	/* Note: ODP_SHM_PROC/ODP_SHM_SINGLE_VA flags are currently ignored. */
	shm_zone(mz)->flags = flags;
	shm_zone(mz)->size = size;

	odp_spinlock_unlock(&shm_tbl->lock);

	return idx_to_handle(idx);
}

odp_shm_t odp_shm_import(const char *remote_name, odp_instance_t odp_inst,
			 const char *local_name)
{
	shm_block_t *block;
	const struct rte_memzone *mz;
	char mz_name[RTE_MEMZONE_NAMESIZE];
	int idx;

	if (remote_name == NULL) {
		_ODP_ERR("SHM remote name missing\n");
		return ODP_SHM_INVALID;
	}

	if (local_name && strlen(local_name) + 1 > ODP_SHM_NAME_LEN) {
		_ODP_ERR("SHM local name too long (max %d)\n", ODP_SHM_NAME_LEN);
		return ODP_SHM_INVALID;
	}

	snprintf(mz_name, RTE_MEMZONE_NAMESIZE, SHM_BLOCK_NAME, odp_inst, 0,
		 remote_name);
	mz_name[RTE_MEMZONE_NAMESIZE - 1] = 0;

	mz = rte_memzone_lookup(mz_name);
	if (mz == NULL) {
		_ODP_ERR("Unable to find remote SHM block: %s\n", remote_name);
		return ODP_SHM_INVALID;
	}

	if (!(shm_zone(mz)->flags & ODP_SHM_EXPORT)) {
		_ODP_ERR("Not exported SHM block!\n");
		return ODP_SHM_INVALID;
	}

	odp_spinlock_lock(&shm_tbl->lock);

	/* An instance may have only a single handle to the same block */
	if (mz_to_shm_block(mz) != NULL) {
		odp_spinlock_unlock(&shm_tbl->lock);
		_ODP_ERR("SHM block already exists: %s\n", remote_name);
		return ODP_SHM_INVALID;
	}

	idx = find_free_block();
	if (idx < 0) {
		odp_spinlock_unlock(&shm_tbl->lock);
		_ODP_ERR("No free SHM blocks left\n");
		return ODP_SHM_INVALID;
	}
	block = &shm_tbl->block[idx];

	block->mz = mz;

	if (local_name == NULL)
		block->name[0] = 0;
	else
		_odp_strcpy(block->name, local_name, ODP_SHM_NAME_LEN);

	block->type = SHM_TYPE_REMOTE;
	block->size = shm_zone(mz)->size;

	odp_spinlock_unlock(&shm_tbl->lock);

	return idx_to_handle(idx);
}

int odp_shm_free(odp_shm_t shm)
{
	shm_block_t *block;
	int ret = 0;

	odp_spinlock_lock(&shm_tbl->lock);

	if (!handle_is_valid(shm)) {
		odp_spinlock_unlock(&shm_tbl->lock);
		return -1;
	}

	block = &shm_tbl->block[handle_to_idx(shm)];

	/* Only the creator of memzone can free it */
	if (block->type == SHM_TYPE_LOCAL)
		ret = rte_memzone_free(block->mz);

	block->mz = NULL;

	odp_spinlock_unlock(&shm_tbl->lock);

	return ret;
}

odp_shm_t odp_shm_lookup(const char *name)
{
	odp_spinlock_lock(&shm_tbl->lock);

	for (uint32_t idx = 0; idx < shm_tbl->num_blocks; idx++) {
		if (shm_tbl->block[idx].mz &&
		    strncmp(name, shm_tbl->block[idx].name,
			    ODP_SHM_NAME_LEN) == 0) {
			odp_spinlock_unlock(&shm_tbl->lock);
			return idx_to_handle(idx);
		}
	}

	odp_spinlock_unlock(&shm_tbl->lock);

	return ODP_SHM_INVALID;
}

void *odp_shm_addr(odp_shm_t shm)
{
	void *addr;

	odp_spinlock_lock(&shm_tbl->lock);

	if (!handle_is_valid(shm)) {
		odp_spinlock_unlock(&shm_tbl->lock);
		return NULL;
	}

	addr = shm_tbl->block[handle_to_idx(shm)].mz->addr;

	odp_spinlock_unlock(&shm_tbl->lock);

	return addr;
}

static bool range_in_one_page(uintptr_t addr, uint64_t size, uint64_t page_size)
{
	uintptr_t last;

	if (page_size == 0)
		return false;

	if (size == 0)
		return true;

	last = addr + size - 1;

	return addr / page_size == last / page_size;
}

/* Length of the IOVA contiguous range that starts from 'addr', at most 'len' bytes */
static uint64_t iova_contig_len(uintptr_t addr, uint64_t len, uint64_t page_size)
{
	const struct rte_memseg_list *msl;
	const struct rte_memseg *ms;
	uintptr_t page;
	rte_iova_t next;

	if (page_size == 0 || len == 0)
		return 0;

	if (rte_eal_iova_mode() == RTE_IOVA_VA)
		return len;

	msl = rte_mem_virt2memseg_list((const void *)addr);
	if (msl == NULL)
		return 0;

	page = addr - addr % page_size;
	ms = rte_mem_virt2memseg((const void *)page, msl);

	if (ms == NULL || ms->iova == RTE_BAD_IOVA)
		return 0;

	next = ms->iova + page_size;

	for (page += page_size; page < addr + len; page += page_size, next += page_size) {
		ms = rte_mem_virt2memseg((const void *)page, msl);

		if (ms == NULL || ms->iova != next)
			return page - addr;
	}

	return len;
}

/* The first segment is the longest IOVA contiguous range from the beginning of
 * the block (or the first page if IOVA is not available). The rest of the block
 * (if any) is reported as a second segment without IOVA and PA. */
static uint32_t shm_segments(const shm_block_t *block, odp_shm_segment_info_t seg[2])
{
	const struct rte_memzone *mz = block->mz;
	uintptr_t addr = (uintptr_t)mz->addr;
	uint64_t size = block->size;
	uint64_t page_size = mz->hugepage_sz;
	uint64_t contig_len = iova_contig_len(addr, size, page_size);
	uint64_t first_len = size;
	uint32_t num = 1;
	phys_addr_t pa;

	if (size != 0 && page_size != 0 && contig_len != size &&
	    !range_in_one_page(addr, size, page_size)) {
		num = 2;
		first_len = contig_len ? contig_len : page_size - addr % page_size;
	}

	seg[0].addr = addr;
	seg[0].iova = ODP_SHM_IOVA_INVALID;
	seg[0].pa   = ODP_SHM_PA_INVALID;
	seg[0].len  = first_len;

	if (contig_len > 0 && mz->iova != RTE_BAD_IOVA)
		seg[0].iova = mz->iova;

	if (seg[0].iova != ODP_SHM_IOVA_INVALID && rte_eal_iova_mode() == RTE_IOVA_PA) {
		seg[0].pa = seg[0].iova;
	} else if (range_in_one_page(addr, first_len, page_size)) {
		pa = rte_mem_virt2phy(mz->addr);

		if (pa != RTE_BAD_IOVA)
			seg[0].pa = pa;
	}

	if (num == 2) {
		seg[1].addr = addr + first_len;
		seg[1].iova = ODP_SHM_IOVA_INVALID;
		seg[1].pa   = ODP_SHM_PA_INVALID;
		seg[1].len  = size - first_len;
	}

	return num;
}

int odp_shm_info(odp_shm_t shm, odp_shm_info_t *info)
{
	shm_block_t *block;
	odp_shm_segment_info_t seg[2];
	int idx = handle_to_idx(shm);

	odp_spinlock_lock(&shm_tbl->lock);

	if (!handle_is_valid(shm)) {
		odp_spinlock_unlock(&shm_tbl->lock);
		return -1;
	}

	block = &shm_tbl->block[idx];

	memset(info, 0, sizeof(odp_shm_info_t));

	info->name = block->name;
	info->addr = block->mz->addr;
	info->size = block->size;
	info->page_size = block->mz->hugepage_sz;
	info->flags = shm_zone(block->mz)->flags;
	info->num_seg = shm_segments(block, seg);

	odp_spinlock_unlock(&shm_tbl->lock);

	return 0;
}

int odp_shm_segment_info(odp_shm_t shm, uint32_t index, uint32_t num,
			 odp_shm_segment_info_t seg_info[])
{
	shm_block_t *block;
	odp_shm_segment_info_t seg[2];
	uint32_t i, num_seg;
	int idx = handle_to_idx(shm);

	odp_spinlock_lock(&shm_tbl->lock);

	if (!handle_is_valid(shm)) {
		odp_spinlock_unlock(&shm_tbl->lock);
		return -1;
	}

	block = &shm_tbl->block[idx];
	num_seg = shm_segments(block, seg);

	if (num == 0 || index >= num_seg || num > num_seg - index) {
		odp_spinlock_unlock(&shm_tbl->lock);
		_ODP_ERR("Invalid segment index %u, num %u (SHM has %u segments)\n",
			 index, num, num_seg);
		return -1;
	}

	for (i = 0; i < num; i++)
		seg_info[i] = seg[index + i];

	odp_spinlock_unlock(&shm_tbl->lock);

	return 0;
}

typedef struct {
	odp_system_meminfo_t *info;
	odp_system_memblock_t *memblock;
	int32_t blocks;
	int32_t max_num;

} memzone_walker_data_t;

static void walk_memzone(const struct rte_memzone *mz, void *arg)
{
	memzone_walker_data_t *data = arg;
	shm_block_t *block = mz_to_shm_block(mz);
	odp_system_memblock_t *memblock;
	int32_t cur = data->blocks;
	const char *name;

	data->info->total_mapped += mz->len;
	data->blocks++;

	if (block != NULL) {
		name = block->name;
		data->info->total_used += block->size;
		data->info->total_overhead += mz->len - block->size;
	} else { /* DPDK internal reservations */
		name = mz->name;
		data->info->total_used += mz->len;
	}

	if (cur >= data->max_num)
		return;
	memblock = &data->memblock[cur];

	_odp_strcpy(memblock->name, name, ODP_SYSTEM_MEMBLOCK_NAME_LEN);

	memblock->addr = (uintptr_t)mz->addr;
	memblock->used = mz->len;
	memblock->overhead = block != NULL ? mz->len - block->size : 0;
	memblock->page_size = mz->hugepage_sz;
}

int32_t odp_system_meminfo(odp_system_meminfo_t *info, odp_system_memblock_t memblock[],
			   int32_t max_num)
{
	memzone_walker_data_t walker_data;

	memset(info, 0, sizeof(odp_system_meminfo_t));
	memset(&walker_data, 0, sizeof(memzone_walker_data_t));
	walker_data.max_num = max_num;
	walker_data.info = info;
	walker_data.memblock = memblock;

	odp_spinlock_lock(&shm_tbl->lock);

	rte_memzone_walk(walk_memzone, (void *)&walker_data);

	odp_spinlock_unlock(&shm_tbl->lock);

	return walker_data.blocks;
}

void odp_shm_print_all(void)
{
	shm_block_t *block;

	odp_spinlock_lock(&shm_tbl->lock);

	_ODP_PRINT("\nShared memory blocks\n--------------------\n");

	for (uint32_t idx = 0; idx < shm_tbl->num_blocks; idx++) {
		block = &shm_tbl->block[idx];
		if (block->mz == NULL)
			continue;
		_ODP_PRINT("  %s: addr: %p, len: %" PRIu64 " page size: %" PRIu64 "\n",
			   block->name, block->mz->addr,
			   block->size, block->mz->hugepage_sz);
	}

	odp_spinlock_unlock(&shm_tbl->lock);

	_ODP_PRINT("\nDPDK memzones\n-------------\n");
	rte_memzone_dump(stdout);
	_ODP_PRINT("\n");
}

void odp_shm_print(odp_shm_t shm)
{
	shm_block_t *block;
	int idx = handle_to_idx(shm);

	odp_spinlock_lock(&shm_tbl->lock);

	if (!handle_is_valid(shm)) {
		odp_spinlock_unlock(&shm_tbl->lock);
		return;
	}

	block = &shm_tbl->block[idx];

	_ODP_PRINT("\nSHM block info\n--------------\n");
	_ODP_PRINT(" name:       %s\n",   block->name);
	_ODP_PRINT(" type:       %s\n",   block->type == SHM_TYPE_LOCAL ? "local" : "remote");
	_ODP_PRINT(" flags:      0x%x\n", shm_zone(block->mz)->flags);
	_ODP_PRINT(" start:      %p\n",   block->mz->addr);
	_ODP_PRINT(" len:        %" PRIu64 "\n", block->size);
	_ODP_PRINT(" page size:  %" PRIu64 "\n", block->mz->hugepage_sz);
	_ODP_PRINT(" NUMA ID:    %" PRIi32 "\n", block->mz->socket_id);
	_ODP_PRINT("\n");

	odp_spinlock_unlock(&shm_tbl->lock);
}

uint64_t odp_shm_to_u64(odp_shm_t hdl)
{
	return _odp_pri(hdl);
}
