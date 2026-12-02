/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2013-2018 Linaro Limited
 * Copyright (c) 2019-2026 Nokia
 */

#include <odp/api/align.h>
#include <odp/api/deprecated.h>
#include <odp/api/hints.h>
#include <odp/api/pool.h>
#include <odp/api/shared_memory.h>
#include <odp/api/std_types.h>
#include <odp/api/ticketlock.h>

#include <odp/api/plat/pool_inline_types.h>

#include <odp_buffer_internal.h>
#include <odp_config_internal.h>
#include <odp_debug_internal.h>
#include <odp_event_internal.h>
#include <odp_event_validation_internal.h>
#include <odp_event_vector_internal.h>
#include <odp_init_internal.h>
#include <odp_libconfig_internal.h>
#include <odp_macros_internal.h>
#include <odp_packet_internal.h>
#include <odp_pool_internal.h>
#include <odp_string_internal.h>
#include <odp_timer_internal.h>

#include <rte_config.h>
#include <rte_errno.h>
#include <rte_malloc.h>
#include <rte_mempool.h>
#include <rte_mbuf.h>
#include <rte_mbuf_pool_ops.h>
#include <rte_version.h>
/* ppc64 rte_memcpy.h (included through rte_mempool.h) may define vector */
#if defined(__PPC64__) && defined(vector)
	#undef vector
#endif

#include <inttypes.h>
#include <math.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* Pool name format */
#define POOL_NAME_FORMAT "%" PRIu64 "-%d-%s"

/* Default alignment for buffers */
#define BUFFER_ALIGN_DEFAULT ODP_CACHE_LINE_SIZE
ODP_STATIC_ASSERT(_ODP_CHECK_IS_POWER2(BUFFER_ALIGN_DEFAULT), "Buffer align must be power of two");

/* Buffer data starts at mbuf base + sizeof(odp_buffer_hdr_t). DPDK mempool objects are cache line
 * aligned, so buffer data is cache line aligned when the header size is a cache line multiple.
 * odp_pool_capability() reports this as buf.max_align. */
ODP_STATIC_ASSERT(sizeof(odp_buffer_hdr_t) % ODP_CACHE_LINE_SIZE == 0,
		  "Buffer header size must be divisible by ODP_CACHE_LINE_SIZE");

/* Packet data starts at mbuf base + sizeof(odp_packet_hdr_t) + RTE_PKTMBUF_HEADROOM. DPDK mempool
 * objects are cache line aligned, so packet data is cache line aligned when both terms of the
 * offset are cache line multiples. odp_pool_capability() reports this as pkt.max_align. */
ODP_STATIC_ASSERT(sizeof(odp_packet_hdr_t) % ODP_CACHE_LINE_SIZE == 0,
		  "Packet header size must be divisible by ODP_CACHE_LINE_SIZE");
ODP_STATIC_ASSERT(RTE_PKTMBUF_HEADROOM % ODP_CACHE_LINE_SIZE == 0,
		  "RTE_PKTMBUF_HEADROOM must be divisible by ODP_CACHE_LINE_SIZE");

/* Maximum packet user area size */
#define MAX_UAREA_SIZE 2048

#define ROUNDUP_DIV(a, b) (((a) + ((b) - 1)) / (b))

ODP_STATIC_ASSERT(CONFIG_INTERNAL_POOLS < CONFIG_POOLS,
		  "Internal pool count needs to be less than total configured pool count");

/* The pool table ptr - resides in shared memory */
pool_global_t *_odp_pool_glb;

#include <odp/visibility_begin.h>

/* Fill in pool header field offsets for inline functions */
const _odp_pool_inline_offset_t _odp_pool_inline ODP_ALIGNED_CACHE = {
	.index             = offsetof(pool_t, pool_idx),
	.seg_len           = offsetof(pool_t, seg_len),
	.uarea_size        = offsetof(pool_t, param_uarea_size),
	.ext_head_offset   = offsetof(pool_t, ext_head_offset)
};

#include <odp/visibility_end.h>

struct mem_cb_arg_t {
	uint8_t *addr;
	uintptr_t min_data_addr;
	uintptr_t max_data_addr;
	odp_bool_t match;
};

struct priv_data_t {
	pool_t *pool;
	odp_pool_type_t type;
	int event_type;
};

static void ptr_from_mempool(struct rte_mempool *mp ODP_UNUSED, void *opaque,
			     struct rte_mempool_memhdr *memhdr,
			     unsigned int mem_idx ODP_UNUSED)
{
	struct mem_cb_arg_t *args = (struct mem_cb_arg_t *)opaque;
	uint8_t *min_addr = (uint8_t *)memhdr->addr;
	uint8_t *max_addr = min_addr + memhdr->len;

	/* Match found already */
	if (args->match)
		return;

	if (args->addr >= min_addr && args->addr < max_addr)
		args->match = true;
}

static pool_t *find_pool(_odp_event_hdr_t *event_hdr)
{
	int i;

	for (i = 0; i < CONFIG_POOLS; i++) {
		pool_t *pool = _odp_pool_entry_from_idx(i);
		struct mem_cb_arg_t args;

		if (pool->rte_mempool == NULL)
			continue;

		args.addr = (uint8_t *)event_hdr;
		args.match = false;
		rte_mempool_mem_iter(pool->rte_mempool, ptr_from_mempool, &args);

		if (args.match)
			return pool;
	}

	return NULL;
}

static int read_config_file(pool_global_t *pool_gbl)
{
	const char *str;
	int val = 0;

	_ODP_PRINT("Pool config:\n");

	str = "pool.pkt.max_num";
	if (!_odp_libconfig_lookup_int(str, &val)) {
		_ODP_ERR("Config option '%s' not found.\n", str);
		return -1;
	}

	if (val < 0 || val > CONFIG_POOL_MAX_NUM) {
		_ODP_ERR("Bad value %s = %u\n", str, val);
		return -1;
	}

	pool_gbl->config.pkt_max_num = val;
	_ODP_PRINT("  %s: %i\n", str, val);

	_ODP_PRINT("\n");

	return 0;
}

int _odp_pool_init_global(void)
{
	uint32_t i;
	odp_shm_t shm;

	shm = odp_shm_reserve("_odp_pool_global", sizeof(pool_global_t),
			      ODP_CACHE_LINE_SIZE, 0);

	_odp_pool_glb = odp_shm_addr(shm);

	if (_odp_pool_glb == NULL)
		return -1;

	memset(_odp_pool_glb, 0, sizeof(pool_global_t));
	_odp_pool_glb->shm = shm;

	if (read_config_file(_odp_pool_glb)) {
		odp_shm_free(shm);
		 _odp_pool_glb = NULL;
		return -1;
	}

	for (i = 0; i < CONFIG_POOLS; i++) {
		pool_t *pool = _odp_pool_entry_from_idx(i);

		odp_ticketlock_init(&pool->lock);
		pool->pool_idx = i;
	}

	_ODP_DBG("\nPool init global\n");
	_ODP_DBG("  event_hdr_t size:            %zu\n", sizeof(_odp_event_hdr_t));
	_ODP_DBG("  odp_buffer_hdr_t size:       %zu\n", sizeof(odp_buffer_hdr_t));
	_ODP_DBG("  odp_packet_hdr_t size:       %zu\n", sizeof(odp_packet_hdr_t));
	_ODP_DBG("  odp_timeout_hdr_t size:      %zu\n", sizeof(odp_timeout_hdr_t));
	_ODP_DBG("  odp_event_vector_hdr_t size: %zu\n", sizeof(odp_event_vector_hdr_t));

	_ODP_DBG("\n");

	return 0;
}

int _odp_pool_init_local(void)
{
	return 0;
}

int _odp_pool_term_global(void)
{
	int ret;

	if (_odp_pool_glb == NULL)
		return 0;

	ret = odp_shm_free(_odp_pool_glb->shm);
	if (ret < 0)
		_ODP_ERR("SHM free failed\n");

	return ret;
}

int _odp_pool_term_local(void)
{
	return 0;
}

int _odp_event_is_valid(odp_event_t event)
{
	const char *reason;
	pool_t *pool;
	_odp_event_hdr_t *event_hdr = _odp_event_hdr(event);

	if (odp_unlikely(event == ODP_EVENT_INVALID))
		return 0;

	/* Check that buffer header is from a known pool */
	pool = find_pool(event_hdr);
	if (odp_unlikely(pool == NULL))
		return 0;

	if (odp_unlikely(pool != _odp_pool_entry(event_hdr->hdr.pool)))
		return 0;

	if (odp_unlikely(event_hdr->hdr.index >= pool->rte_mempool->size))
		return 0;

	if (odp_unlikely(rte_mbuf_check(_odp_event_to_mbuf(event), 1, &reason))) {
		_ODP_ERR("rte_mbuf_check(): %s\n", reason);
		return 0;
	}

	return 1;
}

int odp_pool_capability(odp_pool_capability_t *capa)
{
	odp_pool_stats_opt_t supported_stats;
	/* Reserve pools for internal usage */
	unsigned int max_pools = CONFIG_POOLS - CONFIG_INTERNAL_POOLS;

	memset(capa, 0, sizeof(odp_pool_capability_t));

	capa->max_pools = max_pools;

	supported_stats.all = 0;
	supported_stats.bit.available = 1;

	/* Buffer pools */
	capa->buf.max_pools = max_pools;
	capa->buf.max_align = ODP_CACHE_LINE_SIZE;
	capa->buf.max_size  = _ODP_ROUNDDOWN_POWER2(CONFIG_PACKET_SEG_SIZE, BUFFER_ALIGN_DEFAULT) -
				_ODP_EV_ENDMARK_SIZE;
	capa->buf.max_num   = CONFIG_POOL_MAX_NUM;
	capa->buf.max_uarea_size   = MAX_UAREA_SIZE;
	capa->buf.uarea_persistence = true;
	capa->buf.min_cache_size   = 0;
	capa->buf.max_cache_size   = RTE_MEMPOOL_CACHE_MAX_SIZE;
	capa->buf.stats.all = supported_stats.all;

	/* Packet pools */
	capa->pkt.max_align        = ODP_CACHE_LINE_SIZE;
	capa->pkt.max_pools        = max_pools;
	capa->pkt.max_len          = CONFIG_PACKET_MAX_SEG_LEN - _ODP_EV_ENDMARK_SIZE;
	capa->pkt.max_num          = _odp_pool_glb->config.pkt_max_num;
	capa->pkt.min_headroom     = RTE_PKTMBUF_HEADROOM;
	capa->pkt.max_headroom     = RTE_PKTMBUF_HEADROOM;
	capa->pkt.min_tailroom     = CONFIG_PACKET_TAILROOM;
	capa->pkt.max_segs_per_pkt = PKT_MAX_SEGS;
	capa->pkt.min_seg_len      = CONFIG_PACKET_SEG_LEN_MIN;
	capa->pkt.max_seg_len      = CONFIG_PACKET_MAX_SEG_LEN;
	capa->pkt.max_uarea_size   = MAX_UAREA_SIZE;
	capa->pkt.uarea_persistence = true;
	capa->pkt.min_cache_size   = 0;
	capa->pkt.max_cache_size   = RTE_MEMPOOL_CACHE_MAX_SIZE;
	capa->pkt.stats.all = supported_stats.all;

	/* Timeout pools */
	capa->tmo.max_pools = max_pools;
	capa->tmo.max_num   = CONFIG_POOL_MAX_NUM;
	capa->tmo.max_uarea_size   = MAX_UAREA_SIZE;
	capa->tmo.uarea_persistence = true;
	capa->tmo.min_cache_size   = 0;
	capa->tmo.max_cache_size   = RTE_MEMPOOL_CACHE_MAX_SIZE;
	capa->tmo.stats.all = supported_stats.all;

	/* Packet vector pools */
	capa->ODP_DEPRECATE(vector).max_pools      = max_pools;
	capa->ODP_DEPRECATE(vector).max_num        = CONFIG_POOL_MAX_NUM;
	capa->ODP_DEPRECATE(vector).max_uarea_size   = MAX_UAREA_SIZE;
	capa->ODP_DEPRECATE(vector).uarea_persistence = true;
	capa->ODP_DEPRECATE(vector).max_size       = CONFIG_PACKET_VECTOR_MAX_SIZE;
	capa->ODP_DEPRECATE(vector).min_cache_size = 0;
	capa->ODP_DEPRECATE(vector).max_cache_size = RTE_MEMPOOL_CACHE_MAX_SIZE;
	capa->ODP_DEPRECATE(vector).stats.all = supported_stats.all;

	/* Event vector pools */
	capa->event_vector.max_pools = max_pools;
	capa->event_vector.max_num   = CONFIG_POOL_MAX_NUM;
	capa->event_vector.max_size  = CONFIG_EVENT_VECTOR_MAX_SIZE;
	capa->event_vector.max_uarea_size = MAX_UAREA_SIZE;
	capa->event_vector.uarea_persistence = true;
	capa->event_vector.min_cache_size = 0;
	capa->event_vector.max_cache_size = RTE_MEMPOOL_CACHE_MAX_SIZE;
	capa->event_vector.stats.all = supported_stats.all;

	return 0;
}

struct mbuf_ctor_arg {
	pool_t	*pool;
	uint16_t seg_buf_offset; /* To skip the ODP buf/pkt/tmo header */
	uint16_t seg_buf_size;   /* size of user data */
	odp_pool_type_t type;    /* ODP pool type */
	int event_type;          /* ODP event type */
};

static int check_params(const odp_pool_param_t *params)
{
	odp_pool_capability_t capa;

	if (!params || odp_pool_capability(&capa) < 0)
		return -1;

	switch (params->type) {
	case ODP_POOL_BUFFER:
		if (params->buf.num == 0) {
			_ODP_ERR("buf.num zero\n");
			return -1;
		}

		if (params->buf.num > capa.buf.max_num) {
			_ODP_ERR("buf.num too large %u\n", params->buf.num);
			return -1;
		}

		if (params->buf.size > capa.buf.max_size) {
			_ODP_ERR("buf.size too large %u\n", params->buf.size);
			return -1;
		}

		if (params->buf.align > capa.buf.max_align) {
			_ODP_ERR("buf.align too large %u\n", params->buf.align);
			return -1;
		}

		if (!_ODP_CHECK_IS_POWER2(params->buf.align)) {
			_ODP_ERR("buf.align not power of two %u\n", params->buf.align);
			return -1;
		}

		if (params->buf.cache_size > capa.buf.max_cache_size) {
			_ODP_ERR("buf.cache_size too large %u\n", params->buf.cache_size);
			return -1;
		}

		if (params->buf.uarea_size > capa.buf.max_uarea_size) {
			_ODP_ERR("buf.uarea_size too large %u\n", params->buf.uarea_size);
			return -1;
		}

		if (params->stats.all & ~capa.buf.stats.all) {
			_ODP_ERR("Unsupported pool statistics counter\n");
			return -1;
		}

		break;

	case ODP_POOL_PACKET:
		if (params->pkt.align > capa.pkt.max_align) {
			_ODP_ERR("pkt.align too large %u\n", params->pkt.align);
			return -1;
		}

		if (!_ODP_CHECK_IS_POWER2(params->pkt.align)) {
			_ODP_ERR("pkt.align not power of two %u\n", params->pkt.align);
			return -1;
		}

		if (params->pkt.num == 0) {
			_ODP_ERR("pkt.num zero\n");
			return -1;
		}

		if (params->pkt.num > capa.pkt.max_num) {
			_ODP_ERR("pkt.num too large %u\n", params->pkt.num);
			return -1;
		}

		if (params->pkt.max_num > capa.pkt.max_num) {
			_ODP_ERR("pkt.max_num too large %u\n", params->pkt.max_num);
			return -1;
		}

		if (params->pkt.seg_len > capa.pkt.max_seg_len) {
			_ODP_ERR("pkt.seg_len too large %u\n", params->pkt.seg_len);
			return -1;
		}

		if (params->pkt.uarea_size > capa.pkt.max_uarea_size) {
			_ODP_ERR("pkt.uarea_size too large %u\n", params->pkt.uarea_size);
			return -1;
		}

		if (params->pkt.headroom > capa.pkt.max_headroom) {
			_ODP_ERR("pkt.headroom too large %u\n", params->pkt.headroom);
			return -1;
		}

		if (params->pkt.cache_size > capa.pkt.max_cache_size) {
			_ODP_ERR("pkt.cache_size too large %u\n", params->pkt.cache_size);
			return -1;
		}

		if (params->stats.all & ~capa.pkt.stats.all) {
			_ODP_ERR("Unsupported pool statistics counter\n");
			return -1;
		}

		break;

	case ODP_POOL_TIMEOUT:
		if (params->tmo.num == 0) {
			_ODP_ERR("tmo.num zero\n");
			return -1;
		}

		if (params->tmo.num > capa.tmo.max_num) {
			_ODP_ERR("tmo.num too large %u\n", params->tmo.num);
			return -1;
		}

		if (params->tmo.cache_size > capa.tmo.max_cache_size) {
			_ODP_ERR("tmo.cache_size too large %u\n", params->tmo.cache_size);
			return -1;
		}

		if (params->tmo.uarea_size > capa.tmo.max_uarea_size) {
			_ODP_ERR("tmo.uarea_size too large %u\n", params->tmo.uarea_size);
			return -1;
		}

		if (params->stats.all & ~capa.tmo.stats.all) {
			_ODP_ERR("Unsupported pool statistics counter\n");
			return -1;
		}

		break;
#if ODP_DEPRECATED_API
	case ODP_POOL_VECTOR:
		if (params->vector.num == 0) {
			_ODP_ERR("vector.num zero\n");
			return -1;
		}

		if (params->vector.num > capa.vector.max_num) {
			_ODP_ERR("vector.num too large %u\n", params->vector.num);
			return -1;
		}

		if (params->vector.max_size == 0) {
			_ODP_ERR("vector.max_size zero\n");
			return -1;
		}

		if (params->vector.max_size > capa.vector.max_size) {
			_ODP_ERR("vector.max_size too large %u\n", params->vector.max_size);
			return -1;
		}

		if (params->vector.cache_size > capa.vector.max_cache_size) {
			_ODP_ERR("vector.cache_size too large %u\n", params->vector.cache_size);
			return -1;
		}

		if (params->vector.uarea_size > capa.vector.max_uarea_size) {
			_ODP_ERR("vector.uarea_size too large %u\n", params->vector.uarea_size);
			return -1;
		}

		if (params->stats.all & ~capa.vector.stats.all) {
			_ODP_ERR("Unsupported pool statistics counter\n");
			return -1;
		}

		break;
#endif
	case ODP_POOL_EVENT_VECTOR:
		if (params->event_vector.num == 0) {
			_ODP_ERR("event_vector.num zero\n");
			return -1;
		}

		if (params->event_vector.num > capa.event_vector.max_num) {
			_ODP_ERR("event_vector.num too large %u\n", params->event_vector.num);
			return -1;
		}

		if (params->event_vector.max_size == 0) {
			_ODP_ERR("event_vector.max_size zero\n");
			return -1;
		}

		if (params->event_vector.max_size > capa.event_vector.max_size) {
			_ODP_ERR("event_vector.max_size too large %u\n",
				 params->event_vector.max_size);
			return -1;
		}

		if (params->event_vector.cache_size > capa.event_vector.max_cache_size) {
			_ODP_ERR("event_vector.cache_size too large %u\n",
				 params->event_vector.cache_size);
			return -1;
		}

		if (params->event_vector.uarea_size > capa.event_vector.max_uarea_size) {
			_ODP_ERR("event_vector.uarea_size too large %u\n",
				 params->event_vector.uarea_size);
			return -1;
		}

		if (params->stats.all & ~capa.event_vector.stats.all) {
			_ODP_ERR("Unsupported pool statistics counter\n");
			return -1;
		}

		break;

	default:
		_ODP_ERR("bad pool type %i\n", params->type);
		return -1;
	}

	return 0;
}

static unsigned int calc_cache_size(uint32_t pool_size, uint32_t max_num)
{
	unsigned int cache_size;
	unsigned int max_supported = pool_size / 1.5;
	int num_threads = odp_global_ro.init_param.num_control +
				odp_global_ro.init_param.num_worker;

	if (max_num == 0)
		return 0;

	cache_size = RTE_MIN(max_num, max_supported);

	while (cache_size) {
		if ((pool_size % cache_size) == 0)
			break;
		cache_size--;
	}

	if (odp_unlikely(cache_size == 0)) {
		cache_size = RTE_MIN(max_num, max_supported);
		_ODP_DBG("Using nonoptimal cache size: %d\n", cache_size);
	}

	/* Cache size of one exposes DPDK implementation bug */
	if (cache_size == 1)
		cache_size = 0;

	_ODP_DBG("Cache_size: %d\n", cache_size);

	if (num_threads && cache_size) {
		unsigned int total_cache_size = num_threads * cache_size;

		if (total_cache_size >= pool_size)
			_ODP_DBG("Entire pool fits into thread local caches. "
				 "Pool starvation may occur if the pool is used "
				 "by multiple threads.\n");
	}

	return cache_size;
}

static void format_pool_name(const char *name, char *rte_name)
{
	int i = 0;

	/* Use pid and counter to make name unique */
	do {
		snprintf(rte_name, RTE_MEMPOOL_NAMESIZE, POOL_NAME_FORMAT,
			 (odp_instance_t)odp_global_ro.main_pid, i++, name);
		rte_name[RTE_MEMPOOL_NAMESIZE - 1] = 0;
	} while (rte_mempool_lookup(rte_name) != NULL);
}

static int reserve_uarea(pool_t *pool, uint32_t uarea_size, uint32_t num_pkt)
{
	odp_shm_t shm;
	char uarea_name[ODP_SHM_NAME_LEN];

	pool->uarea_shm = ODP_SHM_INVALID;

	if (uarea_size == 0) {
		pool->param_uarea_size = 0;
		pool->uarea_size = 0;
		pool->uarea_shm_size = 0;
		return 0;
	}

	snprintf(uarea_name, ODP_SHM_NAME_LEN, "_odp_pool_%03i_uarea_%s",
		 pool->pool_idx, pool->name);
	uarea_name[ODP_SHM_NAME_LEN - 1] = 0;

	pool->param_uarea_size = uarea_size;
	pool->uarea_size = _ODP_ROUNDUP_CACHE_LINE(uarea_size);
	pool->uarea_shm_size = num_pkt * (uint64_t)pool->uarea_size;

	shm = odp_shm_reserve(uarea_name, pool->uarea_shm_size, ODP_PAGE_SIZE, 0);

	if (shm == ODP_SHM_INVALID)
		return -1;

	pool->uarea_shm = shm;
	pool->uarea_base_addr = odp_shm_addr(shm);
	return 0;
}

/* If unused pool found, return it locked */
static pool_t *get_unused_pool(void)
{
	pool_t *pool;

	for (int i = 0; i < CONFIG_POOLS; i++) {
		pool = _odp_pool_entry_from_idx(i);
		odp_ticketlock_lock(&pool->lock);

		if (pool->rte_mempool != NULL) {
			odp_ticketlock_unlock(&pool->lock);
			continue;
		}

		return pool;
	}

	return NULL;
}

static inline uint16_t get_mbuf_priv_size(uint16_t len)
{
	const uint16_t priv_size = len - sizeof(struct rte_mbuf);

	return _ODP_ROUNDUP_ALIGN(priv_size, RTE_MBUF_PRIV_ALIGN);
}

static void init_obj_priv_data(struct rte_mempool *mp ODP_UNUSED, void *arg, void *mbuf,
			       unsigned int i)
{
	struct priv_data_t *priv_data = arg;
	struct rte_mbuf *mb = mbuf;
	_odp_event_hdr_t *event_hdr = (_odp_event_hdr_t *)mbuf;
	odp_event_vector_hdr_t *evv_hdr;
	pool_t *pool = priv_data->pool;
	void *uarea = pool->uarea_base_addr + i * pool->uarea_size;
	void **obj_uarea;

	if (priv_data->type != ODP_POOL_PACKET)
		/* No need for headroom in non-packet objects */
		mb->data_off = 0;

	event_hdr->hdr.index = i;
	event_hdr->hdr.pool = _odp_pool_handle(pool);
	event_hdr->hdr.event_type = priv_data->event_type;
	event_hdr->hdr.subtype = ODP_EVENT_NO_SUBTYPE;

	switch (priv_data->type) {
	case ODP_POOL_BUFFER:
		obj_uarea = &((odp_buffer_hdr_t *)mbuf)->uarea_addr;
		break;
	case ODP_POOL_PACKET:
		obj_uarea = &_odp_packet_hdr_from_mbuf(mbuf)->uarea_addr;
		break;
	case ODP_POOL_TIMEOUT:
		obj_uarea = &((odp_timeout_hdr_t *)mbuf)->uarea_addr;
		break;
	case ODP_DEPRECATE(ODP_POOL_VECTOR):
	case ODP_POOL_EVENT_VECTOR:
		evv_hdr = (odp_event_vector_hdr_t *)mbuf;
		evv_hdr->event_type = ODP_EVENT_ANY;
		obj_uarea = &evv_hdr->uarea_addr;
		break;
	default:
		_ODP_ABORT("Invalid pool type: %i\n", priv_data->type);
	}

	*obj_uarea = uarea;

	if (uarea && pool->params.uarea_init.init_fn)
		pool->params.uarea_init.init_fn(uarea, pool->param_uarea_size,
						pool->params.uarea_init.args, i);

	if (priv_data->type == ODP_POOL_BUFFER || priv_data->type == ODP_POOL_PACKET) {
		mb->buf_len -= _ODP_EV_ENDMARK_SIZE;
		_odp_event_endmark_set(_odp_event_from_mbuf(mb));
	}
}

odp_pool_t _odp_pool_create(const char *name, const odp_pool_param_t *params,
			    odp_pool_type_t type_2)
{
	pool_t *pool = get_unused_pool();
	uint32_t num, cache_size, priv_size, align = 0, data_size, seg_size = 0, uarea_size = 0;
	const uint32_t hroom = RTE_PKTMBUF_HEADROOM, trailer = _ODP_EV_ENDMARK_SIZE;
	struct priv_data_t priv_data;
	struct rte_mempool *mp;
	char rte_name[RTE_MEMPOOL_NAMESIZE];
	odp_pool_t pool_hdl = ODP_POOL_INVALID;

	if (pool == NULL)
		return ODP_POOL_INVALID;

	memset(&pool->memset_mark, 0, sizeof(pool_t) - offsetof(pool_t, memset_mark));
	priv_data.pool = pool;
	priv_data.type = params->type;

	if (name)
		_odp_strcpy(pool->name, name, ODP_POOL_NAME_LEN);

	switch (params->type) {
	case ODP_POOL_BUFFER:
		num = params->buf.num;
		cache_size = params->buf.cache_size;
		priv_size = get_mbuf_priv_size(sizeof(odp_buffer_hdr_t));
		align = params->buf.align > 0 ? params->buf.align : BUFFER_ALIGN_DEFAULT;
		align = _ODP_MAX(align, (uint32_t)CONFIG_BUFFER_ALIGN_MIN);
		data_size = _ODP_ROUNDUP_ALIGN(params->buf.size + trailer, align);
		uarea_size = params->buf.uarea_size;
		priv_data.event_type = ODP_EVENT_BUFFER;
		break;
	case ODP_POOL_PACKET:
		num = params->pkt.num;
		cache_size = params->pkt.cache_size;
		priv_size = get_mbuf_priv_size(sizeof(odp_packet_hdr_t));
		align = params->pkt.align > 0 ? params->pkt.align : CONFIG_BUFFER_ALIGN_MIN;
		align = _ODP_MAX(align, (uint32_t)CONFIG_BUFFER_ALIGN_MIN);
		data_size = _ODP_MAX(params->pkt.seg_len, (uint32_t)CONFIG_PACKET_SEG_LEN_MIN);
		data_size = _ODP_MAX(data_size, params->pkt.len);

		if (params->pkt.max_len > 0 &&
		    ROUNDUP_DIV(params->pkt.max_len, data_size) > num)
			data_size = ROUNDUP_DIV(params->pkt.max_len, num);

		data_size = _ODP_ROUNDUP_ALIGN(hroom + data_size + CONFIG_PACKET_TAILROOM +
					       trailer, align);
		/* Segment size minus headroom might be rounded down by the driver (e.g. ixgbe) to
		 * the nearest multiple of 1024. Round it up here to make sure the requested size
		 * is still going to fit without segmentation. */
		data_size = _ODP_ROUNDUP_ALIGN(data_size - hroom, CONFIG_PACKET_SEG_LEN_MIN) +
					       hroom;
		data_size = _ODP_MIN(data_size, (uint16_t)UINT16_MAX);
		seg_size = data_size - trailer;
		uarea_size = params->pkt.uarea_size;
		priv_data.event_type = ODP_EVENT_PACKET;
		break;
	case ODP_POOL_TIMEOUT:
		num = params->tmo.num;
		cache_size = params->tmo.cache_size;
		priv_size = get_mbuf_priv_size(sizeof(odp_timeout_hdr_t));
		data_size = 0;
		uarea_size = params->tmo.uarea_size;
		priv_data.event_type = ODP_EVENT_TIMEOUT;
		break;
	case ODP_DEPRECATE(ODP_POOL_VECTOR):
		num = params->ODP_DEPRECATE(vector).num;
		cache_size = params->ODP_DEPRECATE(vector).cache_size;
		priv_size = get_mbuf_priv_size(sizeof(odp_event_vector_hdr_t) +
				params->ODP_DEPRECATE(vector).max_size * sizeof(odp_packet_t));
		data_size = 0;
		uarea_size = params->ODP_DEPRECATE(vector).uarea_size;
		priv_data.event_type = ODP_DEPRECATE(ODP_EVENT_PACKET_VECTOR);
		break;
	case ODP_POOL_EVENT_VECTOR:
		num = params->event_vector.num;
		cache_size = params->event_vector.cache_size;
		priv_size = get_mbuf_priv_size(sizeof(odp_event_vector_hdr_t) +
					       params->event_vector.max_size * sizeof(odp_event_t));
		data_size = 0;
		uarea_size = params->event_vector.uarea_size;
		priv_data.event_type = ODP_EVENT_VECTOR;
		break;
	default:
		odp_ticketlock_unlock(&pool->lock);
		_ODP_ERR("Bad pool type %i\n", params->type);
		return ODP_POOL_INVALID;
	}

	_ODP_DBG("Pool type: %d, name: %s, num: %u, priv area size: %u, alignment: %u,"
		 "data room size: %u, segment size: %u, uarea_size: %u\n", priv_data.event_type,
		 pool->name, num, priv_size, align, data_size, seg_size, uarea_size);

	if (priv_size > UINT16_MAX || data_size > UINT16_MAX) {
		odp_ticketlock_unlock(&pool->lock);
		_ODP_ERR("Invalid element size(s), private: %u, data room: %u (max: %u)\n",
			 priv_size, data_size, UINT16_MAX);
		return ODP_POOL_INVALID;
	}

	format_pool_name(pool->name, rte_name);
	mp = rte_pktmbuf_pool_create(rte_name, num, calc_cache_size(num, cache_size), priv_size,
				     data_size, rte_socket_id());

	if (mp == NULL) {
		odp_ticketlock_unlock(&pool->lock);
		_ODP_ERR("Cannot init DPDK mbuf pool: %s\n", rte_strerror(rte_errno));
		return ODP_POOL_INVALID;
	}

	/* Reduce DPDK pktmbuf pool 'mbuf_data_room_size', so that rte_pktmbuf_detach() restores
	 * 'buf_len' to a value that excludes possible endmark trailer. Without this, an indirect
	 * mbuf detached during free has its 'buf_len' reset to the full data_size, which corrupts
	 * the endmark validation when the mbuf is reused. */
	if ((params->type == ODP_POOL_PACKET || params->type == ODP_POOL_BUFFER) && trailer > 0) {
		struct rte_pktmbuf_pool_private *mbp_priv = rte_mempool_get_priv(mp);

		if (mbp_priv->mbuf_data_room_size <= trailer) {
			odp_ticketlock_unlock(&pool->lock);
			_ODP_ERR("Not enough room for endmark\n");
			rte_mempool_free(mp);
			return ODP_POOL_INVALID;
		}
		mbp_priv->mbuf_data_room_size -= trailer;
	}

	if (reserve_uarea(pool, uarea_size, num)) {
		odp_ticketlock_unlock(&pool->lock);
		_ODP_ERR("User area SHM reserve failed\n");
		rte_mempool_free(mp);
		return ODP_POOL_INVALID;
	}

	pool->num = num;
	pool->rte_mempool = mp;
	pool->seg_len = seg_size;
	pool->type_2 = type_2;
	pool->type = params->type;
	pool->params = *params;
	pool->trailer_size = trailer;

	rte_mempool_obj_iter(mp, init_obj_priv_data, &priv_data);

	odp_ticketlock_unlock(&pool->lock);
	pool_hdl = _odp_pool_handle(pool);

	return pool_hdl;
}

odp_pool_t odp_pool_create(const char *name, const odp_pool_param_t *params)
{
	if (check_params(params))
		return ODP_POOL_INVALID;

	return _odp_pool_create(name, params, params->type);
}

odp_pool_t odp_pool_lookup(const char *name)
{
	uint32_t i;
	pool_t *pool;

	for (i = 0; i < CONFIG_POOLS; i++) {
		pool = _odp_pool_entry_from_idx(i);

		odp_ticketlock_lock(&pool->lock);
		if (strcmp(name, pool->name) == 0) {
			/* Found it */
			odp_ticketlock_unlock(&pool->lock);
			return _odp_pool_handle(pool);
		}
		odp_ticketlock_unlock(&pool->lock);
	}

	return ODP_POOL_INVALID;
}

odp_buffer_t odp_buffer_alloc(odp_pool_t pool_hdl)
{
	pool_t *pool;

	_ODP_ASSERT(ODP_POOL_INVALID != pool_hdl);

	pool = _odp_pool_entry(pool_hdl);

	/* Buffer pools are also used by other pool implementations so check both types */
	_ODP_ASSERT(pool->type == ODP_POOL_BUFFER && pool->type_2 == ODP_POOL_BUFFER);

	/* Check that ODP_BUFFER_INVALID and ODP_EVENT_INVALID match for the cast */
	_ODP_ASSERT((uintptr_t)ODP_BUFFER_INVALID == (uintptr_t)ODP_EVENT_INVALID);

	return (odp_buffer_t)_odp_event_alloc(pool);
}

int odp_buffer_alloc_multi(odp_pool_t pool_hdl, odp_buffer_t buf[], int num)
{
	pool_t *pool;

	_ODP_ASSERT(ODP_POOL_INVALID != pool_hdl);

	pool = _odp_pool_entry(pool_hdl);

	/* Buffer pools are also used by other pool implementations so check both types */
	_ODP_ASSERT(pool->type == ODP_POOL_BUFFER && pool->type_2 == ODP_POOL_BUFFER);

	return _odp_event_alloc_multi(pool, (_odp_event_hdr_t **)buf, num);
}

static const char *get_long_type_str(odp_pool_type_t type)
{
	switch (type) {
	case ODP_POOL_BUFFER:
		return "buffer";
	case ODP_POOL_PACKET:
		return "packet";
	case ODP_POOL_TIMEOUT:
		return "timeout";
	case ODP_DEPRECATE(ODP_POOL_VECTOR):
		return "packet vector";
	case ODP_POOL_EVENT_VECTOR:
		return "event vector";
	case ODP_POOL_DMA_COMPL:
		return "dma completion";
	case ODP_POOL_ML_COMPL:
		return "ml completion";
	default:
		return "unknown";
	}
}

static const char *get_short_type_str(odp_pool_type_t type)
{
	switch (type) {
	case ODP_POOL_BUFFER:
		return "B";
	case ODP_POOL_PACKET:
		return "P";
	case ODP_POOL_TIMEOUT:
		return "T";
	case ODP_DEPRECATE(ODP_POOL_VECTOR):
		return "V";
	case ODP_POOL_EVENT_VECTOR:
		return "E";
	case ODP_POOL_DMA_COMPL:
		return "D";
	case ODP_POOL_ML_COMPL:
		return "M";
	default:
		return "-";
	}
}

void odp_pool_print(odp_pool_t pool_hdl)
{
	pool_t *pool = _odp_pool_entry(pool_hdl);
	int max_len = 512;
	char str[max_len];
	int len = 0;
	int n = max_len - 1;

	len += _odp_snprint(&str[len], n - len, "\nPool info\n");
	len += _odp_snprint(&str[len], n - len, "---------\n");
	len += _odp_snprint(&str[len], n - len, "  pool            %" PRIu64 "\n",
			    odp_pool_to_u64(_odp_pool_handle(pool)));
	len += _odp_snprint(&str[len], n - len, "  name            %s\n", pool->name);
	len += _odp_snprint(&str[len], n - len, "  index           %" PRIu32 "\n", pool->pool_idx);
	len += _odp_snprint(&str[len], n - len, "  pool type       %s\n",
			    get_long_type_str(pool->type_2));
	len += _odp_snprint(&str[len], n - len, "  num             %" PRIu32 "\n", pool->num);
	len += _odp_snprint(&str[len], n - len, "  external        %" PRIu8 "\n", pool->pool_ext);
	len += _odp_snprint(&str[len], n - len, "  uarea size      %" PRIu32 "\n",
			    pool->uarea_size);
	len += _odp_snprint(&str[len], n - len, "  user area shm   %" PRIu64 "\n",
			    odp_shm_to_u64(pool->uarea_shm));
	len += _odp_snprint(&str[len], n - len, "  uarea shm size  %" PRIu64 "\n",
			    pool->uarea_shm_size);
	len += _odp_snprint(&str[len], n - len, "  uarea base addr %p\n",
			    (void *)pool->uarea_base_addr);
	str[len] = '\0';

	_ODP_PRINT("%s\n", str);

	rte_mempool_dump(stdout, pool->rte_mempool);
}

void odp_pool_print_all(void)
{
	uint64_t available;
	uint32_t i, index, tot, cache_size;
	uint32_t elt_size, elt_len = 0;
	uint8_t type, ext;
	const int col_width = 24;
	const char *name, *type_c;

	_ODP_PRINT("\nList of all pools\n");
	_ODP_PRINT("-----------------\n");
	_ODP_PRINT(" idx %-*s type   free    tot  cache  elt_len  ext\n", col_width, "name");

	for (i = 0; i < CONFIG_POOLS; i++) {
		pool_t *pool = _odp_pool_entry_from_idx(i);

		odp_ticketlock_lock(&pool->lock);

		if (pool->rte_mempool == NULL) {
			odp_ticketlock_unlock(&pool->lock);
			continue;
		}

		available  = rte_mempool_avail_count(pool->rte_mempool);
		cache_size = pool->rte_mempool->cache_size;
		ext        = pool->pool_ext;
		index      = pool->pool_idx;
		name       = pool->name;
		tot        = pool->rte_mempool->size;
		type       = pool->type;
		elt_size   = pool->rte_mempool->elt_size;

		odp_ticketlock_unlock(&pool->lock);

		if (type == ODP_POOL_BUFFER || type == ODP_POOL_PACKET)
			elt_len = elt_size;

		type_c = get_short_type_str(pool->type_2);

		_ODP_PRINT("%4u %-*s    %s %6" PRIu64 " %6" PRIu32 " %6" PRIu32 " %8" PRIu32 "    "
			   "%" PRIu8 "\n", index, col_width, name, type_c, available, tot,
			   cache_size, elt_len, ext);
	}
	_ODP_PRINT("\n");
}

static void mempool_addr_range(struct rte_mempool *mp ODP_UNUSED, void *opaque,
			       struct rte_mempool_memhdr *memhdr,
			       unsigned int mem_idx ODP_UNUSED)
{
	struct mem_cb_arg_t *args = (struct mem_cb_arg_t *)opaque;
	uintptr_t min_addr = (uintptr_t)memhdr->addr;
	uintptr_t max_addr = min_addr + memhdr->len - 1;

	if (!args->min_data_addr || min_addr < args->min_data_addr)
		args->min_data_addr = min_addr;
	if (!args->max_data_addr || max_addr > args->max_data_addr)
		args->max_data_addr = max_addr;
}

int odp_pool_info(odp_pool_t pool_hdl, odp_pool_info_t *info)
{
	pool_t *pool = _odp_pool_entry(pool_hdl);
	struct mem_cb_arg_t args;

	if (pool == NULL || info == NULL)
		return -1;

	memset(info, 0, sizeof(odp_pool_info_t));

	info->type = pool->type_2;
	info->name = pool->name;

	if (pool->pool_ext) {
		info->pool_ext = 1;
		info->pool_ext_param = pool->ext_param;

	} else if (pool->type_2 == ODP_POOL_DMA_COMPL) {
		info->dma_pool_param.num        = pool->params.buf.num;
		info->dma_pool_param.uarea_size = pool->params.buf.uarea_size;
		info->dma_pool_param.cache_size = pool->params.buf.cache_size;

	} else if (pool->type_2 == ODP_POOL_ML_COMPL) {
		info->ml_pool_param.num        = pool->params.buf.num;
		info->ml_pool_param.uarea_size = pool->params.buf.uarea_size;
		info->ml_pool_param.cache_size = pool->params.buf.cache_size;

	} else {
		info->params = pool->params;
	}

	if (pool->type == ODP_POOL_PACKET)
		info->pkt.max_num = pool->rte_mempool->size;

	memset(&args, 0, sizeof(struct mem_cb_arg_t));
	rte_mempool_mem_iter(pool->rte_mempool, mempool_addr_range, &args);
	info->min_data_addr = args.min_data_addr;
	info->max_data_addr = args.max_data_addr;

	return 0;
}

int odp_pool_destroy(odp_pool_t pool_hdl)
{
	pool_t *pool;

	if (pool_hdl == ODP_POOL_INVALID) {
		_ODP_ERR("Invalid pool handle\n");
		return -1;
	}

	pool = _odp_pool_entry(pool_hdl);
	if (pool->rte_mempool == NULL) {
		_ODP_ERR("No rte_mempool handle available\n");
		return -1;
	}

	rte_mempool_free(pool->rte_mempool);
	pool->rte_mempool = NULL;

	if (pool->uarea_shm != ODP_SHM_INVALID)
		odp_shm_free(pool->uarea_shm);

	return 0;
}

void odp_pool_param_init(odp_pool_param_t *params)
{
	memset(params, 0, sizeof(odp_pool_param_t));
	params->pkt.headroom = RTE_PKTMBUF_HEADROOM;
	params->buf.cache_size = RTE_MEMPOOL_CACHE_MAX_SIZE;
	params->pkt.cache_size = RTE_MEMPOOL_CACHE_MAX_SIZE;
	params->tmo.cache_size = RTE_MEMPOOL_CACHE_MAX_SIZE;
	params->ODP_DEPRECATE(vector).cache_size = RTE_MEMPOOL_CACHE_MAX_SIZE;
	params->event_vector.cache_size = RTE_MEMPOOL_CACHE_MAX_SIZE;
}

uint64_t odp_pool_to_u64(odp_pool_t hdl)
{
	return _odp_pri(hdl);
}

unsigned int odp_pool_max_index(void)
{
	return CONFIG_POOLS - 1;
}

int odp_pool_stats(odp_pool_t pool_hdl, odp_pool_stats_t *stats)
{
	pool_t *pool;

	if (odp_unlikely(pool_hdl == ODP_POOL_INVALID)) {
		_ODP_ERR("Invalid pool handle\n");
		return -1;
	}
	if (odp_unlikely(stats == NULL)) {
		_ODP_ERR("Output buffer NULL\n");
		return -1;
	}

	pool = _odp_pool_entry(pool_hdl);

	/* Zero everything else but per thread statistics */
	memset(stats, 0, offsetof(odp_pool_stats_t, thread));

	if (pool->params.stats.bit.available)
		stats->available = rte_mempool_avail_count(pool->rte_mempool);

	return 0;
}

int odp_pool_stats_selected(odp_pool_t pool_hdl, odp_pool_stats_selected_t *stats,
			    const odp_pool_stats_opt_t *opt)
{
	pool_t *pool;

	if (odp_unlikely(pool_hdl == ODP_POOL_INVALID)) {
		_ODP_ERR("Invalid pool handle\n");
		return -1;
	}
	if (odp_unlikely(stats == NULL)) {
		_ODP_ERR("Output buffer NULL\n");
		return -1;
	}
	if (odp_unlikely(opt == NULL)) {
		_ODP_ERR("Pool counters NULL\n");
		return -1;
	}

	pool = _odp_pool_entry(pool_hdl);

	if (odp_unlikely(opt->all & ~pool->params.stats.all)) {
		_ODP_ERR("Trying to read disabled counter\n");
		return -1;
	}

	if (opt->bit.available)
		stats->available = rte_mempool_avail_count(pool->rte_mempool);

	return 0;
}

int odp_pool_stats_reset(odp_pool_t pool_hdl ODP_UNUSED)
{
	return 0;
}

/* No actual packet head or buffer data pointer alignment requirement. Anyway, require even byte
 * address. */
#define EXT_MIN_HEAD_ALIGN 2

/*
 * Round up the space we reserve for objhdr up to cache line size. The rte_mbuf
 * that comes after this must be cache line aligned.
 */
#define SIZEOF_OBJHDR _ODP_ROUNDUP_CACHE_LINE(sizeof(struct rte_mempool_objhdr))

int odp_pool_ext_capability(odp_pool_type_t type,
			    odp_pool_ext_capability_t *capa)
{
	odp_pool_stats_opt_t supported_stats;

	_ODP_ASSERT(capa != NULL);
	memset(capa, 0, sizeof(odp_pool_ext_capability_t));

	switch (type) {
	case ODP_POOL_PACKET:
		capa->pkt.max_num_buf = _odp_pool_glb->config.pkt_max_num;
		capa->pkt.max_buf_size = CONFIG_PACKET_SEG_SIZE;
		capa->pkt.odp_header_size = SIZEOF_OBJHDR + sizeof(odp_packet_hdr_t);
		capa->pkt.odp_trailer_size = _ODP_EV_ENDMARK_SIZE;
		capa->pkt.min_mem_align = ODP_CACHE_LINE_SIZE;
		capa->pkt.min_buf_align = ODP_CACHE_LINE_SIZE;
		capa->pkt.min_head_align = EXT_MIN_HEAD_ALIGN;
		capa->pkt.buf_size_aligned = 0;
		capa->pkt.max_headroom = RTE_PKTMBUF_HEADROOM;
		capa->pkt.max_headroom_size = RTE_PKTMBUF_HEADROOM;
		capa->pkt.max_segs_per_pkt = PKT_MAX_SEGS;
		capa->pkt.max_uarea_size = MAX_UAREA_SIZE;
		capa->pkt.uarea_persistence = true;
		break;
	case ODP_POOL_BUFFER:
		capa->buf.max_num_buf = CONFIG_POOL_MAX_NUM;
		capa->buf.max_buf_size = CONFIG_PACKET_SEG_SIZE;
		capa->buf.odp_header_size = SIZEOF_OBJHDR + sizeof(odp_buffer_hdr_t);
		capa->buf.odp_trailer_size = _ODP_EV_ENDMARK_SIZE;
		capa->buf.min_mem_align = ODP_CACHE_LINE_SIZE;
		capa->buf.min_buf_align = ODP_CACHE_LINE_SIZE;
		capa->buf.min_data_align = EXT_MIN_HEAD_ALIGN;
		capa->buf.buf_size_aligned = 0;
		capa->buf.max_uarea_size = MAX_UAREA_SIZE;
		capa->buf.uarea_persistence = true;
		break;
	case ODP_POOL_TIMEOUT:
	case ODP_DEPRECATE(ODP_POOL_VECTOR):
	case ODP_POOL_EVENT_VECTOR:
	case ODP_POOL_DMA_COMPL:
	case ODP_POOL_ML_COMPL:
		return 0;
	default:
		_ODP_ERR("Invalid pool type: %d\n", type);
		return -1;
	}

	supported_stats.all = 0;
	capa->type = type;
	capa->max_pools = CONFIG_POOLS - CONFIG_INTERNAL_POOLS;
	capa->min_cache_size = 0;
	capa->max_cache_size = RTE_MEMPOOL_CACHE_MAX_SIZE;
	capa->stats.all = supported_stats.all;

	return 0;
}

void odp_pool_ext_param_init(odp_pool_type_t type, odp_pool_ext_param_t *param)
{
	_ODP_ASSERT(param != NULL);
	memset(param, 0, sizeof(*param));

	if (type != ODP_POOL_PACKET && type != ODP_POOL_BUFFER)
		return;

	param->type       = type;
	param->cache_size = RTE_MEMPOOL_CACHE_MAX_SIZE;

	if (type == ODP_POOL_PACKET)
		param->pkt.headroom = RTE_PKTMBUF_HEADROOM;
}

static int check_pool_ext_param(const odp_pool_ext_param_t *param)
{
	odp_pool_ext_capability_t capa;

	if (odp_pool_ext_capability(param->type, &capa)) {
		_ODP_ERR("Capa failed\n");
		return -1;
	}

	if (capa.max_pools == 0) {
		_ODP_ERR("Pool type not supported\n");
		return -1;
	}

	if (param->type == ODP_POOL_BUFFER) {
		const uint32_t min_buf_size = capa.buf.odp_header_size +
			param->buf.app_header_size + capa.buf.odp_trailer_size;

		if (param->buf.num_buf > capa.buf.max_num_buf) {
			_ODP_ERR("Too many buffers\n");
			return -1;
		}

		if (param->buf.buf_size > capa.buf.max_buf_size) {
			_ODP_ERR("Too large buffer size %u\n", param->buf.buf_size);
			return -1;
		}

		if (param->buf.buf_size <= min_buf_size) {
			_ODP_ERR("Too small buffer size %u\n", param->buf.buf_size);
			return -1;
		}

		if (param->buf.uarea_size > capa.buf.max_uarea_size) {
			_ODP_ERR("Too large user area size %u\n", param->buf.uarea_size);
			return -1;
		}

		if ((sizeof(odp_buffer_hdr_t) + param->buf.app_header_size) %
		    capa.buf.min_data_align) {
			_ODP_ERR("Data pointer not %u byte aligned\n", capa.buf.min_data_align);
			return -1;
		}
	} else {
		const uint32_t min_buf_size = capa.pkt.odp_header_size +
			param->pkt.app_header_size + RTE_PKTMBUF_HEADROOM +
			capa.pkt.odp_trailer_size;

		if (param->pkt.num_buf > capa.pkt.max_num_buf) {
			_ODP_ERR("Too many packet buffers\n");
			return -1;
		}

		if (param->pkt.buf_size > capa.pkt.max_buf_size) {
			_ODP_ERR("Too large packet buffer size %u\n", param->pkt.buf_size);
			return -1;
		}

		if (param->pkt.buf_size <= min_buf_size) {
			_ODP_ERR("Too small packet buffer size %u\n", param->pkt.buf_size);
			return -1;
		}

		if (param->pkt.uarea_size > capa.pkt.max_uarea_size) {
			_ODP_ERR("Too large user area size %u\n", param->pkt.uarea_size);
			return -1;
		}

		if (param->pkt.headroom > capa.pkt.max_headroom) {
			_ODP_ERR("Too large headroom size\n");
			return -1;
		}

		if ((sizeof(odp_packet_hdr_t) + param->pkt.app_header_size) %
		    capa.pkt.min_head_align) {
			_ODP_ERR("Head pointer not %u byte aligned\n", capa.pkt.min_head_align);
			return -1;
		}
	}

	if (param->cache_size > capa.max_cache_size) {
		_ODP_ERR("Too large cache size %u\n", param->cache_size);
		return -1;
	}

	if (param->stats.all != capa.stats.all) {
		_ODP_ERR("Pool statistics not supported\n");
		return -1;
	}

	return 0;
}

odp_pool_t odp_pool_ext_create(const char *name,
			       const odp_pool_ext_param_t *params)
{
	struct rte_mempool *mp = NULL;
	unsigned int cache_size;
	size_t hdr_size, priv_size;
	pool_t *pool;
	uint32_t buf_size, blk_size, num, uarea_size;
	const char *type_str;
	char pool_name[ODP_POOL_NAME_LEN];
	char rte_name[RTE_MEMPOOL_NAMESIZE];

	if (check_pool_ext_param(params))
		return ODP_POOL_INVALID;

	if (name == NULL)
		pool_name[0] = 0;
	else
		_odp_strcpy(pool_name, name, ODP_POOL_NAME_LEN);

	pool = get_unused_pool();
	if (!pool)
		return ODP_POOL_INVALID;

	memset(&pool->memset_mark, 0, sizeof(pool_t) - offsetof(pool_t, memset_mark));

	if (params->type == ODP_POOL_BUFFER) {
		type_str = "buffer";
		hdr_size = sizeof(odp_buffer_hdr_t) + params->buf.app_header_size;
		buf_size = params->buf.buf_size;
		num = params->buf.num_buf;
		uarea_size = params->buf.uarea_size;
	} else {
		type_str = "packet";
		hdr_size = sizeof(odp_packet_hdr_t) + params->pkt.app_header_size;
		buf_size = params->pkt.buf_size;
		num = params->pkt.num_buf;
		uarea_size = params->pkt.uarea_size;
	}
	blk_size = buf_size - SIZEOF_OBJHDR - hdr_size;
	priv_size = hdr_size - sizeof(struct rte_mbuf);

	_ODP_DBG("type: %s, name: %s, num: %u, len: %u, blk_size: %u, uarea_size: %d, "
		 "hdr_size: %zu\n", type_str, pool_name, num, buf_size, blk_size, uarea_size,
		 hdr_size);

	cache_size = params->cache_size;
	cache_size = calc_cache_size(num, cache_size);

	format_pool_name(pool_name, rte_name);

	mp = rte_mempool_create_empty(rte_name, num, hdr_size + blk_size, cache_size,
				      sizeof(struct rte_pktmbuf_pool_private), rte_socket_id(), 0);

	if (mp == NULL) {
		_ODP_ERR("Failed to create empty DPDK packet pool\n");
		goto error;
	}

	if (rte_mempool_set_ops_byname(mp, rte_mbuf_best_mempool_ops(), NULL)) {
		_ODP_ERR("Failed setting mempool operations\n");
		goto error;
	}

	/* Exclude endmark trailer, so that rte_pktmbuf_detach() restores the correct 'buf_len' */
	struct rte_pktmbuf_pool_private mbp_priv = {
		.mbuf_data_room_size = blk_size - _ODP_EV_ENDMARK_SIZE,
		.mbuf_priv_size = priv_size,
	};

	rte_pktmbuf_pool_init(mp, &mbp_priv);

	/*
	 * Would like to call rte_mempool_ops_alloc(), but it doesn't
	 * appear to be included in the libraries provided by Ubuntu or
	 * Fedora.
	 */
	if (rte_mempool_get_ops(mp->ops_index)->alloc(mp)) {
		_ODP_ERR("Mempool alloc operation failed\n");
		goto error;
	}

	pool->ext_param = *params;
	pool->ext_head_offset = hdr_size;
	pool->trailer_size = _ODP_EV_ENDMARK_SIZE;
	pool->num = num;
	pool->num_populated = 0;
	pool->pool_ext = 1;
	pool->seg_len = blk_size - pool->trailer_size;
	pool->type = params->type;
	pool->type_2 = params->type;
	strcpy(pool->name, pool_name);

	if (reserve_uarea(pool, uarea_size, num)) {
		_ODP_ERR("User area SHM reserve failed\n");
		goto error;
	}

	pool->rte_mempool = mp;
	_ODP_DBG("Header/element/trailer size: %u/%u/%u, total pool size: %lu\n",
		 mp->header_size, mp->elt_size, mp->trailer_size,
		 (unsigned long)((mp->header_size + mp->elt_size + mp->trailer_size) * num));
	odp_ticketlock_unlock(&pool->lock);

	return _odp_pool_handle(pool);

error:
	if (mp)
		rte_mempool_free(mp);
	odp_ticketlock_unlock(&pool->lock);
	return ODP_POOL_INVALID;
}

/* External memory element initializer
 *
 * This is a combination of rte_pktmbuf_init in rte_mbuf.c and testpmd_mbuf_ctor in testpmd.c
 */
static void init_ext_obj(struct rte_mempool *mp, void *arg, void *mbuf, unsigned int i)
{
	struct mbuf_ctor_arg *mb_ctor_arg = arg;
	struct rte_mbuf *mb = mbuf;
	pool_t *pool = mb_ctor_arg->pool;
	void *uarea = pool->uarea_base_addr + i * pool->uarea_size;
	_odp_event_hdr_t *event_hdr = (_odp_event_hdr_t *)mbuf;
	odp_event_vector_hdr_t *evv_hdr;
	void **obj_uarea;
	uint32_t app_hdr_offset;
	odp_pool_ext_param_t *p = &pool->ext_param;

	if (p->type == ODP_POOL_BUFFER)
		app_hdr_offset = sizeof(odp_buffer_hdr_t);
	else
		app_hdr_offset = sizeof(odp_packet_hdr_t);

	RTE_ASSERT(mp->elt_size >= sizeof(struct rte_mbuf));
	memset(mb, 0, app_hdr_offset);
	/* Start of buffer is just after the ODP type specific header
	 * which contains in the very beginning the rte_mbuf struct */
	mb->buf_addr = (char *)mb + mb_ctor_arg->seg_buf_offset;
#if RTE_IOVA_IN_MBUF
	mb->buf_iova = rte_mempool_virt2iova(mb) + mb_ctor_arg->seg_buf_offset;
#endif
	mb->buf_len = mb_ctor_arg->seg_buf_size;
	memset(mb->buf_addr, 0, mb->buf_len);
	mb->priv_size = rte_pktmbuf_priv_size(mp);

	/* Keep some headroom between start of buffer and data */
	if (mb_ctor_arg->type == ODP_POOL_PACKET) {
		mb->data_off = RTE_PKTMBUF_HEADROOM;
		mb->port = 0xff;
		mb->vlan_tci = 0;
	} else {
		mb->data_off = 0;
	}

	/* Init some constant fields */
	mb->pool = mp;
	mb->nb_segs = 1;
	mb->ol_flags = 0;
	rte_mbuf_refcnt_set(mb, 1);
	mb->next = NULL;
	/* Save index, might be useful for debugging purposes */
	event_hdr->hdr.index = i;
	event_hdr->hdr.pool = _odp_pool_handle(pool);
	event_hdr->hdr.event_type = mb_ctor_arg->event_type;
	event_hdr->hdr.subtype = ODP_EVENT_NO_SUBTYPE;

	switch (mb_ctor_arg->type) {
	case ODP_POOL_BUFFER:
		obj_uarea = &((odp_buffer_hdr_t *)mbuf)->uarea_addr;
		break;
	case ODP_POOL_PACKET:
		obj_uarea = &_odp_packet_hdr_from_mbuf(mbuf)->uarea_addr;
		break;
	case ODP_POOL_TIMEOUT:
		obj_uarea = &((odp_timeout_hdr_t *)mbuf)->uarea_addr;
		break;
	case ODP_DEPRECATE(ODP_POOL_VECTOR):
	case ODP_POOL_EVENT_VECTOR:
		evv_hdr = (odp_event_vector_hdr_t *)mbuf;
		evv_hdr->event_type = ODP_EVENT_ANY;
		obj_uarea = &evv_hdr->uarea_addr;
		break;
	default:
		_ODP_ABORT("Invalid pool type: %i\n", mb_ctor_arg->type);
	}

	*obj_uarea = uarea;

	if (uarea && pool->ext_param.uarea_init.init_fn)
		pool->ext_param.uarea_init.init_fn(uarea, pool->param_uarea_size,
						   pool->ext_param.uarea_init.args, i);

	if (mb_ctor_arg->type == ODP_POOL_BUFFER || mb_ctor_arg->type == ODP_POOL_PACKET) {
		mb->buf_len -= _ODP_EV_ENDMARK_SIZE;
		_odp_event_endmark_set(_odp_event_from_mbuf(mb));
	}
}

int odp_pool_ext_populate(odp_pool_t pool_hdl, void *buf[], uint32_t buf_size,
			  uint32_t num, uint32_t flags)
{
	pool_t *pool;
	uint32_t num_populated, expected_buf_size;
	uint32_t hdr_offset;
	struct rte_mempool *mp;
	struct rte_mempool_memhdr **memhdrs;
	void **mbufs;

	if (pool_hdl == ODP_POOL_INVALID) {
		_ODP_ERR("Bad pool handle\n");
		return -1;
	}

	pool = _odp_pool_entry(pool_hdl);

	if ((pool->type != ODP_POOL_PACKET && pool->type != ODP_POOL_BUFFER) ||
	    pool->pool_ext == 0) {
		_ODP_ERR("Bad pool type\n");
		return -1;
	}

	if (pool->populate_done) {
		_ODP_ERR("Pool already populated\n");
		return -1;
	}

	if (pool->type == ODP_POOL_BUFFER) {
		expected_buf_size = pool->ext_param.buf.buf_size;
		hdr_offset = sizeof(odp_buffer_hdr_t) + pool->ext_param.buf.app_header_size;
	} else {
		expected_buf_size = pool->ext_param.pkt.buf_size;
		hdr_offset = sizeof(odp_packet_hdr_t) + pool->ext_param.pkt.app_header_size;
	}

	if (num && buf_size != expected_buf_size) {
		_ODP_ERR("Bad buffer size\n");
		return -1;
	}

	num_populated = pool->num_populated;

	if (num_populated + num > pool->num) {
		_ODP_ERR("Trying to over populate the pool\n");
		return -1;
	}

	if ((num_populated + num < pool->num) && flags) {
		_ODP_ERR("Unexpected flags: 0x%x\n", flags);
		return -1;
	}

	if (num == 0) {
		if (flags & ODP_POOL_POPULATE_DONE)
			pool->populate_done = 1;
		return 0;
	}

	/* Validate all buffers before modifying anything, so that a failed call is a no-op */
	for (uint32_t i = 0; i < num; i++) {
		/*
		 * rte_mbuf must be cache line aligned, so that is our
		 * requirement also for buffers.
		 */
		if ((uintptr_t)buf[i] & (ODP_CACHE_LINE_SIZE - 1)) {
			_ODP_ERR("Buffer address (%p) does not meet alignment requirements\n",
				 buf[i]);
			return -1;
		}
	}

	/* Table of 'num' mbuf pointers followed by 'num' memhdr pointers */
	mbufs = calloc(2 * (size_t)num, sizeof(void *));
	if (mbufs == NULL) {
		_ODP_ERR("Failed to allocate temporary tables\n");
		return -1;
	}
	memhdrs = (struct rte_mempool_memhdr **)&mbufs[num];

	/* Do all the steps that may fail before modifying the pool */
	for (uint32_t i = 0; i < num; i++) {
		memhdrs[i] = rte_zmalloc(NULL, sizeof(struct rte_mempool_memhdr), 0);

		if (!memhdrs[i]) {
			_ODP_ERR("Failed to allocate rte_mempool_memhdr\n");
			goto error;
		}

		mbufs[i] = (void *)((uintptr_t)buf[i] + SIZEOF_OBJHDR);
	}

	mp = pool->rte_mempool;
	if (rte_mempool_ops_enqueue_bulk(mp, mbufs, num) < 0) {
		_ODP_ERR("Failed to enqueue buffers to rte_mempool\n");
		goto error;
	}

	/* Since we don't know where the buffers are allocated from, make a
	 * memhdr for each buffer. */
	for (uint32_t i = 0; i < num; i++) {
		struct rte_mempool_objhdr *hdr;
		struct rte_mempool_memhdr *memhdr = memhdrs[i];
		struct rte_mbuf *mb = mbufs[i];
		struct odp_pool_ext_param_t *params = &pool->ext_param;
		struct mbuf_ctor_arg mb_ctor_arg;

		memhdr->mp = mp;
		memhdr->addr = buf[i];
		memhdr->iova = rte_mem_virt2iova(buf[i]);
		memhdr->len = buf_size;
		STAILQ_INSERT_TAIL(&mp->mem_list, memhdr, next);
		mp->nb_mem_chunks++;

		hdr = RTE_PTR_SUB(mb, sizeof(*hdr));
		hdr->mp = mp;
		hdr->iova = rte_mem_virt2iova(mb);
		STAILQ_INSERT_TAIL(&mp->elt_list, hdr, next);
		mp->populated_size++;

		mb_ctor_arg.seg_buf_offset = hdr_offset;
		mb_ctor_arg.seg_buf_size = pool->seg_len + pool->trailer_size;
		mb_ctor_arg.type = params->type;
		mb_ctor_arg.event_type = pool->type;
		mb_ctor_arg.pool = pool;
		init_ext_obj(mp, (void *)&mb_ctor_arg, (void *)mb, pool->num_populated);
		pool->num_populated++;
	}

	if (flags & ODP_POOL_POPULATE_DONE)
		pool->populate_done = 1;

	free(mbufs);
	return 0;

error:
	for (uint32_t i = 0; i < num; i++)
		rte_free(memhdrs[i]);

	free(mbufs);
	return -1;
}
