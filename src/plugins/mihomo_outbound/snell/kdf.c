/* SPDX-License-Identifier: Apache-2.0 */
#include <mihomo_outbound/snell/snell.h>
#include <sys/random.h>
#include <vppinfra/interrupt.h>

/* The Snell wire protocol truncates the 32-byte Argon2id result. */
extern int argon2id_hash_raw (u32, u32, u32, const void *, size_t, const void *, size_t, void *,
			      size_t);

enum
{
  KDF_IDLE,
  KDF_PENDING,
  KDF_DONE,
  KDF_FAILED,
  KDF_CANCELLED
};

static void *pending;
static vlib_node_registration_t dispatch_node;
static vlib_node_registration_t kdf_process;

void
snell_kdf_init (void)
{
  clib_interrupt_init (&pending, vec_len (snell_main.flows));
}

static void
derive (u32 pair_index)
{
  snell_flow_t *f = &snell_main.flows[pair_index];
  if (clib_atomic_load_acq_n (&f->kdf_state) == KDF_PENDING)
    {
      /* The pair pins the outbound through release. Resolve the pool index
	 on main and finish using the configuration before yielding. */
      const snell_config_t *cfg = pool_elt_at_index (snell_main.configs, f->config_index);
      clib_thread_index_t thread_index = f->thread_index;
      bool failed = f->state == TX_KEY &&
		    getrandom (f->salt, sizeof (f->salt), GRND_NONBLOCK) != sizeof (f->salt);
      if (!failed)
	failed = argon2id_hash_raw (3, 8, 1, cfg->psk, cfg->psk_len, f->salt, sizeof (f->salt),
				    f->key, sizeof (f->key)) != 0;
      if (PREDICT_FALSE (failed))
	explicit_bzero (f->key, sizeof (f->key));
      u16 result = failed ? KDF_FAILED : KDF_DONE;
      /* The TCP owner can consume or release the flow immediately after publication. */
      if (clib_atomic_bool_cmp_and_swap (&f->kdf_state, KDF_PENDING, result))
	{
	  mihomo_outbound_main.wake_pair (thread_index, pair_index);
	  return;
	}
    }

  /* Cancellation may precede dispatch or race Argon2. Return ownership
     to the client worker, which can differ from the TCP owner. */
  ASSERT (clib_atomic_load_acq_n (&f->kdf_state) == KDF_CANCELLED);
  explicit_bzero (f->key, sizeof (f->key));
  clib_atomic_store_rel_n (&f->kdf_state, KDF_IDLE);
  mihomo_outbound_main.wake_pair (mihomo_pair_owner (pair_index), pair_index);
}

/* Marshal indices on main without the worker barrier taken by the
   cross-thread process RPC. At most one event can exist per flow. */
VLIB_NODE_FN (dispatch_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  int *cursor = (void *) node->runtime_data;
  int start = *cursor, index = start;
  u32 count = 0;
  while (count < MIHOMO_PAIR_BATCH &&
	 (index = clib_interrupt_get_next_and_clear (pending, index)) != -1)
    {
      vlib_process_signal_event (vm, kdf_process.index, 1, index);
      count++;
    }
  /* Resume above this batch, then revisit lower bits set during service. */
  *cursor = index;
  if (index >= 0 || start >= 0)
    vlib_node_set_interrupt_pending (vm, node->node_index);
  return count;
}

VLIB_REGISTER_NODE (dispatch_node, static) = {
  .name = "mihomo-snell-dispatch",
  .runtime_data = &(int){ -1 },
  .runtime_data_bytes = sizeof (int),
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
snell_derive_key (u32 pair_index)
{
  snell_flow_t *f = &snell_main.flows[pair_index];
  u16 state = clib_atomic_load_acq_n (&f->kdf_state);
  if (state == KDF_IDLE)
    {
      f->thread_index = vlib_get_thread_index ();
      clib_atomic_store_rel_n (&f->kdf_state, KDF_PENDING);
      /* Both interrupt bitmaps use relaxed RMWs. Publish the flow before
	 its bit, then the bit before the scheduler interrupt. */
      clib_atomic_fence_rel ();
      clib_interrupt_set_atomic (pending, pair_index);
      clib_atomic_fence_rel ();
      vlib_node_set_interrupt_pending (vlib_get_main_by_index (0), dispatch_node.index);
      return 0;
    }
  if (state == KDF_PENDING)
    return 0;
  if (PREDICT_FALSE (state != KDF_DONE || f->thread_index != vlib_get_thread_index ()))
    return -1;
  vnet_crypto_ctx_t *ctx = f->state == TX_KEY ? f->tx_ctx : f->rx_ctx;
  int rv = vnet_crypto_ctx_set_cipher_key (ctx, f->key, 16) ? 1 : -1;
  explicit_bzero (f->key, sizeof (f->key));
  clib_atomic_store_rel_n (&f->kdf_state, KDF_IDLE);
  return rv;
}

bool
snell_cancel (u32 pair_index)
{
  snell_flow_t *f = &snell_main.flows[pair_index];
  if (clib_atomic_load_acq_n (&f->kdf_state) == KDF_IDLE)
    return true;
  u16 state = clib_atomic_cmp_and_swap (&f->kdf_state, KDF_PENDING, KDF_CANCELLED);
  if (state == KDF_PENDING || state == KDF_CANCELLED)
    return false;
  explicit_bzero (f->key, sizeof (f->key));
  return true;
}
