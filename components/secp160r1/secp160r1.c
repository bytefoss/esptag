/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * micro-ecc is included as source so that its helpers stay private to this file.
 */
#define uECC_SUPPORTS_secp192r1 0
#define uECC_SUPPORTS_secp224r1 0
#define uECC_SUPPORTS_secp256r1 0
#define uECC_SUPPORTS_secp256k1 0
#include "uECC.c"

#include <string.h>

#include "secp160r1.h"

int secp160r1_multiply_base_point(const uint8_t *number, uint8_t *scalar, uint8_t *point_x)
{
	uECC_Curve curve = uECC_secp160r1();
	/* The curve order n is 161 bits, one bit more than a coordinate, so a scalar takes 24 bytes
	 * of whole words and the number being reduced twice that.
	 */
	wordcount_t order_words = BITS_TO_WORDS(curve->num_n_bits);
	uint8_t padded_number[2 * 24] = {0};
	uECC_word_t number_words[2 * uECC_MAX_WORDS];
	uECC_word_t scalar_words[uECC_MAX_WORDS];
	uint8_t scalar_bytes[24];
	uint8_t public_key[2 * SECP160R1_COORDINATE_LEN];

	memcpy(&padded_number[sizeof(padded_number) - 32], number, 32);
	uECC_vli_bytesToNative(number_words, padded_number, sizeof(padded_number));
	uECC_vli_mmod(scalar_words, number_words, curve->n, order_words);
	uECC_vli_nativeToBytes(scalar_bytes, sizeof(scalar_bytes), scalar_words);

	/* micro-ecc takes the scalar as 21 big-endian bytes for this curve. */
	if (!uECC_compute_public_key(&scalar_bytes[sizeof(scalar_bytes) - 21], public_key, curve)) {
		return 0;
	}
	memcpy(scalar, &scalar_bytes[sizeof(scalar_bytes) - SECP160R1_COORDINATE_LEN],
	       SECP160R1_COORDINATE_LEN);
	memcpy(point_x, public_key, SECP160R1_COORDINATE_LEN);

	return 1;
}
