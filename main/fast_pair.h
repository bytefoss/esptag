/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Google Fast Pair provider: GATT service, key-based pairing and the owner account key.
 * Written from the public specification at developers.google.com/nearby/fast-pair.
 */
#ifndef FAST_PAIR_H_
#define FAST_PAIR_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define FAST_PAIR_ACCOUNT_KEY_LEN 16

/* Load the account key from NVS and register the GATT services. Call before the host starts. */
void fast_pair_init(void);

bool fast_pair_has_account_key(void);
const uint8_t *fast_pair_get_account_key(void);

/* Build the advertising payload: the model ID when discoverable, else the account key filter.
 * Returns the payload length. Every call uses a fresh salt for the filter.
 */
size_t fast_pair_build_adv(uint8_t *adv, bool is_discoverable);

void fast_pair_handle_disconnect(uint16_t conn_handle);

/* AES-ECB over whole blocks with a 16 or 32 byte key. Shared with fmdn.c. */
void fast_pair_run_aes_ecb(const uint8_t *key, size_t key_len, const uint8_t *input,
			   uint8_t *output, size_t len, bool is_encrypt);

/* Abort at boot if the crypto does not reproduce Google's published test vectors. */
void fast_pair_check_crypto(void);

#endif /* FAST_PAIR_H_ */
