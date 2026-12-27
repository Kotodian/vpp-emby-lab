/* SPDX-License-Identifier: Apache-2.0 */
#include <mihomo_snell/snell.h>
#include <sys/random.h>
#include <vppinfra/interrupt.h>

/* The Snell wire protocol truncates the 32-byte Argon2id result. */
extern int argon2id_hash_raw (u32, u32, u32, const void *, size_t, const void *, size_t, void *,
			      size_t);

enum
{
  FREE,
  PENDING,
  DONE,
  CANCELLED
};
typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  u32 state;
  clib_thread_index_t thread;
  u8 psk_len;
  u8 generate : 1, failed : 1;
  mihomo_wake_fn *wake;
  u8 salt[16], key[32];
  u8 psk[255];
} kdf_job_t;

STATIC_ASSERT (STRUCT_OFFSET_OF (kdf_job_t, psk) <= CLIB_CACHE_LINE_BYTES,
	       "KDF result spans cache lines");

/* Two slots per pair permit reuse during cancellation. The process owns
   a pending slot until it publishes DONE or observes cancellation. */
static kdf_job_t *jobs;
static void *pending;
static vlib_node_registration_t dispatch_node;
static vlib_node_registration_t kdf_process;

void
snell_kdf_init (void)
{
  vec_validate_aligned (jobs, 2 * vlib_get_n_threads () * PAIRS_PER_WORKER, CLIB_CACHE_LINE_BYTES);
  clib_interrupt_init (&pending, vec_len (jobs));
}

static void
clear_job (kdf_job_t *job)
{
  explicit_bzero (job->psk, sizeof (job->psk));
  explicit_bzero (job->salt, sizeof (job->salt));
  explicit_bzero (job->key, sizeof (job->key));
  clib_atomic_store_rel_n (&job->state, FREE);
}

static void
derive (u32 index)
{
  kdf_job_t *job = &jobs[index];
  if (clib_atomic_load_acq_n (&job->state) == CANCELLED)
    {
      clear_job (job);
      return;
    }
  u32 thread = job->thread;
  mihomo_wake_fn *wake = job->wake;
  job->failed = job->generate && getrandom (job->salt, 16, GRND_NONBLOCK) != 16;
  if (!job->failed)
    job->failed =
      argon2id_hash_raw (3, 8, 1, job->psk, job->psk_len, job->salt, 16, job->key, 32) != 0;
  explicit_bzero (job->psk, sizeof (job->psk));
  if (clib_atomic_cmp_and_swap (&job->state, PENDING, DONE) == PENDING)
    wake (thread, (index + 1) / 2);
  else
    clear_job (job);
}

/* Marshal indices on main without the worker barrier taken by the
   cross-thread process RPC. At most one event can exist per job. */
VLIB_NODE_FN (dispatch_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  int index = -1;
  u32 count = 0;
  while ((index = clib_interrupt_get_next_and_clear (pending, index)) != -1)
    {
      vlib_process_signal_event (vm, kdf_process.index, 1, index);
      count++;
    }
  return count;
}

VLIB_REGISTER_NODE (dispatch_node, static) = {
  .name = "mihomo-snell-dispatch",
  .type = VLIB_NODE_TYPE_SCHED,
  .state = VLIB_NODE_STATE_INTERRUPT,
};

static uword
run_kdf (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  uword *indices = 0;
  while (1)
    {
      vlib_process_wait_for_event (vm);
      vlib_process_get_events (vm, &indices);
      for (u32 i = 0; i < vec_len (indices); i++)
	{
	  if (i && !(i % 4))
	    vlib_process_suspend (vm, 0.0001);
	  derive (indices[i]);
	}
      vec_reset_length (indices);
    }
  return 0;
}

VLIB_REGISTER_NODE (kdf_process, static) = {
  .name = "mihomo-snell-kdf",
  .type = VLIB_NODE_TYPE_PROCESS,
  .function = run_kdf,
  .process_log2_n_stack_bytes = 16,
};

int
snell_submit (snell_flow_t *f, const snell_config_t *cfg, const u8 *salt)
{
  u32 index = 2 * (f - snell_flows) - 1;
  if (clib_atomic_load_acq_n (&jobs[index].state) != FREE)
    index++;
  kdf_job_t *job = &jobs[index];
  if (clib_atomic_load_acq_n (&job->state) != FREE)
    return -1;
  job->thread = vlib_get_thread_index ();
  job->wake = f->wake;
  job->generate = !salt;
  job->psk_len = cfg->psk_len;
  clib_memcpy_fast (job->psk, cfg->psk, cfg->psk_len);
  if (salt)
    clib_memcpy_fast (job->salt, salt, 16);
  f->job = index;
  clib_atomic_store_rel_n (&job->state, PENDING);
  /* The interrupt bit is a relaxed RMW. Publish PENDING before the
     dispatch node takes that bit with clib_interrupt_get_next_and_clear. */
  clib_atomic_fence_rel ();
  clib_interrupt_set_atomic (pending, index);
  /* The scheduler must observe the job bit before the node interrupt. */
  clib_atomic_fence_rel ();
  vlib_node_set_interrupt_pending (vlib_get_main_by_index (0), dispatch_node.index);
  return 0;
}

void
snell_cancel (snell_flow_t *f)
{
  if (!f->job)
    return;
  kdf_job_t *job = &jobs[f->job];
  if (clib_atomic_cmp_and_swap (&job->state, PENDING, CANCELLED) == DONE)
    clear_job (job);
  f->job = 0;
}

int
snell_collect (snell_flow_t *f, vnet_crypto_ctx_t *ctx)
{
  kdf_job_t *job = &jobs[f->job];
  if (clib_atomic_load_acq_n (&job->state) != DONE)
    return 0;
  if (PREDICT_FALSE (job->thread != vlib_get_thread_index ()))
    return -1;
  int rv = !job->failed && vnet_crypto_ctx_set_cipher_key (ctx, job->key, 16) ? 1 : -1;
  if (job->generate)
    clib_memcpy_fast (f->salt, job->salt, 16);
  clear_job (job);
  f->job = 0;
  return rv;
}
