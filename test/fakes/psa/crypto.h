#ifndef FAKE_PSA_CRYPTO_H
#define FAKE_PSA_CRYPTO_H
#include <stddef.h>
#include <stdint.h>
typedef int psa_status_t;
typedef uint32_t psa_key_id_t;
typedef uint32_t psa_algorithm_t;
typedef struct { int dummy; } psa_key_attributes_t;
#define PSA_SUCCESS 0
#define PSA_KEY_ATTRIBUTES_INIT { 0 }
#define PSA_ALG_SHA_256 0x02000009u
#define PSA_ALG_HMAC(h) (0x03800000u | (h))
#define PSA_KEY_USAGE_SIGN_MESSAGE 0x0400u
#define PSA_KEY_TYPE_HMAC 0x1100u
static inline void psa_set_key_usage_flags(psa_key_attributes_t *a, uint32_t f) { (void)a; (void)f; }
static inline void psa_set_key_algorithm(psa_key_attributes_t *a, psa_algorithm_t x) { (void)a; (void)x; }
static inline void psa_set_key_type(psa_key_attributes_t *a, uint32_t t) { (void)a; (void)t; }
static inline void psa_set_key_bits(psa_key_attributes_t *a, size_t b) { (void)a; (void)b; }
psa_status_t psa_import_key(const psa_key_attributes_t *a, const uint8_t *k, size_t n, psa_key_id_t *id);
psa_status_t psa_destroy_key(psa_key_id_t id);
psa_status_t psa_hash_compute(psa_algorithm_t alg, const uint8_t *in, size_t in_len,
			      uint8_t *hash, size_t hash_size, size_t *hash_len);
psa_status_t psa_mac_compute(psa_key_id_t id, psa_algorithm_t alg, const uint8_t *in, size_t in_len,
			     uint8_t *mac, size_t mac_size, size_t *mac_len);
#define PSA_KEY_USAGE_ENCRYPT 0x0100u
#define PSA_KEY_USAGE_DECRYPT 0x0200u
#define PSA_KEY_USAGE_DERIVE 0x4000u
#define PSA_ALG_ECB_NO_PADDING 0x04404400u
#define PSA_ALG_ECDH 0x09020000u
#define PSA_KEY_TYPE_AES 0x2400u
#define PSA_ECC_FAMILY_SECP_R1 0x12u
#define PSA_KEY_TYPE_ECC_KEY_PAIR(curve) (0x7100u | (curve))
psa_status_t psa_cipher_encrypt(psa_key_id_t id, psa_algorithm_t alg, const uint8_t *in, size_t in_len,
				uint8_t *out, size_t out_size, size_t *out_len);
psa_status_t psa_cipher_decrypt(psa_key_id_t id, psa_algorithm_t alg, const uint8_t *in, size_t in_len,
				uint8_t *out, size_t out_size, size_t *out_len);
psa_status_t psa_raw_key_agreement(psa_algorithm_t alg, psa_key_id_t id, const uint8_t *peer,
				   size_t peer_len, uint8_t *out, size_t out_size, size_t *out_len);
#endif
