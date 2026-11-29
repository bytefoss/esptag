/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Host fuzz test for the GATT write parsers. It compiles the real fmdn.c and dult.c against the
 * fake platform in test/fakes/ and drives their write handlers with malformed, boundary, oversized
 * and random input. Built with AddressSanitizer + UndefinedBehaviorSanitizer (see test/run.sh), so
 * any out-of-bounds read, overflow or failed assert aborts the run. The crypto is stubbed: HMAC
 * returns a constant, which lets the fuzzer drive the authenticated branches too.
 */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nvs.h"
#include "psa/crypto.h"
#include "host/ble_hs.h"
#include "secp160r1.h"
#include "fmdn.h"
#include "dult.h"

#include "host/ble_gap.h"
#include "fast_pair.h"

/* The write handlers are static in their source files; the test wrap files expose them. */
int test_access_anos(uint16_t conn, uint16_t handle, struct ble_gatt_access_ctxt *ctxt, void *arg);
int test_access_key_based_pairing(uint16_t c, uint16_t h, struct ble_gatt_access_ctxt *x, void *a);
int test_access_account_key(uint16_t c, uint16_t h, struct ble_gatt_access_ctxt *x, void *a);
int test_access_passkey(uint16_t c, uint16_t h, struct ble_gatt_access_ctxt *x, void *a);

/* ---- platform stubs ---------------------------------------------------------------------- */

#define STUB_MAC_BYTE 0xA5 /* every HMAC byte; the fuzzer forges auth by matching it */

nvs_handle_t tag_nvs;
static int64_t fake_time_us;

void esp_fill_random(void *buf, size_t len) { memset(buf, 0, len); }
uint32_t esp_random(void) { return 0; }
int64_t esp_timer_get_time(void) { return fake_time_us += 1000; }
const char *esp_err_to_name(esp_err_t err) { (void) err; return "stub"; }

/* NVS: the tag is set up as provisioned so every handler branch is reachable. */
esp_err_t nvs_get_blob(nvs_handle_t h, const char *key, void *out, size_t *len)
{
	(void) h;
	if (strcmp(key, "eik") == 0 && *len >= 32) {
		memset(out, 0x11, 32);
		*len = 32;
		return ESP_OK;
	}
	if (strcmp(key, "account_key") == 0 && *len >= 16) {
		memset(out, 0x04, 16);
		*len = 16;
		return ESP_OK;
	}
	return ESP_ERR_NVS_NOT_FOUND;
}
esp_err_t nvs_set_blob(nvs_handle_t h, const char *k, const void *v, size_t n) { return ESP_OK; }
esp_err_t nvs_get_u32(nvs_handle_t h, const char *k, uint32_t *o) { return ESP_ERR_NVS_NOT_FOUND; }
esp_err_t nvs_set_u32(nvs_handle_t h, const char *k, uint32_t v) { return ESP_OK; }
esp_err_t nvs_commit(nvs_handle_t h) { return ESP_OK; }

/* mbuf: a write's bytes live in om->data; reads append into it. to_flat rejects an oversized mbuf,
 * exactly like the NimBLE host, so the parsers see the same truncation/rejection behaviour.
 */
int ble_hs_mbuf_to_flat(const struct os_mbuf *om, void *flat, uint16_t max_len, uint16_t *out_len)
{
	if (om->len > max_len) {
		return 1;
	}
	memcpy(flat, om->data, om->len);
	*out_len = om->len;
	return 0;
}
static struct os_mbuf scratch_mbuf;
struct os_mbuf *ble_hs_mbuf_from_flat(const void *buf, uint16_t len)
{
	assert(len <= OS_MBUF_CAP);
	memcpy(scratch_mbuf.data, buf, len);
	scratch_mbuf.len = len;
	return &scratch_mbuf;
}
int os_mbuf_append(struct os_mbuf *om, const void *data, uint16_t len)
{
	assert((size_t) om->len + len <= OS_MBUF_CAP);
	memcpy(om->data + om->len, data, len);
	om->len += len;
	return 0;
}
int ble_gatts_notify_custom(uint16_t c, uint16_t h, struct os_mbuf *om) { (void) c; (void) h; (void) om; return 0; }
int ble_gatts_indicate_custom(uint16_t c, uint16_t h, struct os_mbuf *om) { (void) c; (void) h; (void) om; return 0; }
int ble_gatts_count_cfg(const struct ble_gatt_svc_def *d) { (void) d; return 0; }
int ble_gatts_add_svcs(const struct ble_gatt_svc_def *d) { (void) d; return 0; }

/* PSA: hashes return a fixed-length pattern; HMAC returns a constant so auth is forgeable. */
psa_status_t psa_import_key(const psa_key_attributes_t *a, const uint8_t *k, size_t n, psa_key_id_t *id)
{
	(void) a; (void) k; (void) n; *id = 1; return PSA_SUCCESS;
}
psa_status_t psa_destroy_key(psa_key_id_t id) { (void) id; return PSA_SUCCESS; }
psa_status_t psa_hash_compute(psa_algorithm_t alg, const uint8_t *in, size_t in_len, uint8_t *hash,
			      size_t hash_size, size_t *hash_len)
{
	(void) alg; (void) in; (void) in_len;
	memset(hash, 0x5A, hash_size);
	*hash_len = hash_size;
	return PSA_SUCCESS;
}
psa_status_t psa_mac_compute(psa_key_id_t id, psa_algorithm_t alg, const uint8_t *in, size_t in_len,
			     uint8_t *mac, size_t mac_size, size_t *mac_len)
{
	(void) id; (void) alg; (void) in; (void) in_len;
	memset(mac, STUB_MAC_BYTE, mac_size);
	*mac_len = mac_size;
	return PSA_SUCCESS;
}

/* AES ECB stubbed as identity, so decrypts are length-preserving and deterministic. */
psa_status_t psa_cipher_encrypt(psa_key_id_t id, psa_algorithm_t alg, const uint8_t *in, size_t in_len,
				uint8_t *out, size_t out_size, size_t *out_len)
{
	(void) id; (void) alg; (void) out_size;
	memcpy(out, in, in_len);
	*out_len = in_len;
	return PSA_SUCCESS;
}
psa_status_t psa_cipher_decrypt(psa_key_id_t id, psa_algorithm_t alg, const uint8_t *in, size_t in_len,
				uint8_t *out, size_t out_size, size_t *out_len)
{
	(void) id; (void) alg; (void) out_size;
	memcpy(out, in, in_len);
	*out_len = in_len;
	return PSA_SUCCESS;
}
psa_status_t psa_raw_key_agreement(psa_algorithm_t alg, psa_key_id_t id, const uint8_t *peer,
				   size_t peer_len, uint8_t *out, size_t out_size, size_t *out_len)
{
	(void) alg; (void) id; (void) peer; (void) peer_len;
	memset(out, 0x33, out_size);
	*out_len = out_size;
	return PSA_SUCCESS;
}

/* The tag's own BLE address a connection was opened on (Key-based Pairing checks it). */
int ble_gap_conn_find(uint16_t handle, struct ble_gap_conn_desc *out)
{
	(void) handle;
	static const uint8_t ota[6] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06};
	out->our_ota_addr.type = 1;
	memcpy(out->our_ota_addr.val, ota, 6);
	out->conn_handle = 0;
	return 0;
}

/* main callbacks the handlers depend on; fast_pair_* now come from the real fast_pair.c. */
void tag_update_advertising(void) {}
void tag_handle_provisioned(void) {}
void tag_handle_account_key_written(void) {}
void tag_schedule_factory_reset(uint32_t delay_ms) { (void) delay_ms; }
void tag_handle_tracking_protection_changed(void) {}
bool tag_is_pairing_mode(void) { return true; }

/* ---- fuzz driver ------------------------------------------------------------------------- */

static uint64_t rng_state = 0x9E3779B97F4A7C15ull;
static uint8_t rand_byte(void)
{
	rng_state = rng_state * 6364136223846793005ull + 1442695040888963407ull;
	return (uint8_t) (rng_state >> 56);
}

static void fuzz_beacon_actions(long iterations)
{
	struct os_mbuf om;
	struct ble_gatt_access_ctxt ctxt;

	for (long i = 0; i < iterations; i++) {
		/* A read first, so a nonce is pending for the write. */
		om.len = 0;
		ctxt.op = BLE_GATT_ACCESS_OP_READ_CHR;
		ctxt.om = &om;
		(void) fmdn_access_beacon_actions(0, 0, &ctxt, NULL);

		uint16_t len = rand_byte() | ((rand_byte() & 0x03) << 8); /* 0..1023 */
		if (len > OS_MBUF_CAP) {
			len = OS_MBUF_CAP;
		}
		for (uint16_t j = 0; j < len; j++) {
			om.data[j] = rand_byte();
		}
		/* Bias toward well-formed frames so deeper branches are exercised. */
		if (len >= 2 && (rand_byte() & 1)) {
			om.data[1] = (uint8_t) (len - 2); /* claimed length matches */
		}
		if (len >= 10 && (rand_byte() & 1)) {
			memset(&om.data[2], STUB_MAC_BYTE, 8); /* forge the auth so it passes */
		}
		if (len >= 1 && (rand_byte() & 1)) {
			om.data[0] = rand_byte() % 0x0B; /* a defined data ID */
		}
		om.len = len;
		ctxt.op = BLE_GATT_ACCESS_OP_WRITE_CHR;
		(void) fmdn_access_beacon_actions(0, 0, &ctxt, NULL);
	}
}

static void fuzz_dult(long iterations)
{
	struct os_mbuf om;
	struct ble_gatt_access_ctxt ctxt;
	static const uint16_t known_opcodes[] = {0x0003, 0x0004, 0x0005, 0x0006, 0x0007, 0x0008,
						 0x0009, 0x000A, 0x0300, 0x0301, 0x0404};

	for (long i = 0; i < iterations; i++) {
		uint16_t len = rand_byte() | ((rand_byte() & 0x03) << 8);
		if (len > OS_MBUF_CAP) {
			len = OS_MBUF_CAP;
		}
		for (uint16_t j = 0; j < len; j++) {
			om.data[j] = rand_byte();
		}
		if (len >= 2 && (rand_byte() & 1)) {
			uint16_t opcode = known_opcodes[rand_byte() % 11];
			om.data[0] = opcode & 0xFF;
			om.data[1] = opcode >> 8;
		}
		om.len = len;
		ctxt.op = BLE_GATT_ACCESS_OP_WRITE_CHR;
		ctxt.om = &om;
		(void) test_access_anos(0, 0, &ctxt, NULL);
	}
}

static void fuzz_fast_pair(long iterations)
{
	struct os_mbuf om;
	struct ble_gatt_access_ctxt ctxt = { .op = BLE_GATT_ACCESS_OP_WRITE_CHR, .om = &om };
	/* The tag's own address, reversed, is what a valid Key-based Pairing request must name. */
	static const uint8_t addr_rev[6] = {0x06, 0x05, 0x04, 0x03, 0x02, 0x01};

	for (long i = 0; i < iterations; i++) {
		uint16_t len = rand_byte() | ((rand_byte() & 0x03) << 8);
		if (len > OS_MBUF_CAP) {
			len = OS_MBUF_CAP;
		}
		for (uint16_t j = 0; j < len; j++) {
			om.data[j] = rand_byte();
		}
		/* Bias toward the two legal lengths (16, or 16 + 64-byte public key). */
		switch (rand_byte() & 3) {
		case 0: len = 16; break;
		case 1: len = 16 + 64; break;
		default: break;
		}
		/* A well-formed request names the tag's address, so some reach the deeper path. */
		if (len >= 8 && (rand_byte() & 1)) {
			om.data[0] = 0x00; /* Key-based Pairing Request */
			memcpy(&om.data[2], addr_rev, 6);
		}
		om.len = len;
		(void) test_access_key_based_pairing(0, 0, &ctxt, NULL);
		/* Account Key write right after, so the pairing key (if set) gets exercised. */
		om.len = (rand_byte() & 1) ? 16 : len;
		if (om.len >= 1) {
			om.data[0] = (rand_byte() & 1) ? 0x04 : rand_byte();
		}
		(void) test_access_account_key(0, 0, &ctxt, NULL);
		om.len = len;
		(void) test_access_passkey(0, 0, &ctxt, NULL);
	}
}

/* Functional check: activating unwanted tracking protection flips the advertised FHN frame type to
 * 0x41 and sets the hashed-flags tracking bit; deactivating returns it to 0x40. The HMAC stub makes
 * the one-time auth forgeable, and the SHA stub fixes the EIK hash, so both writes are accepted.
 */
static void verify_utp_frame(void)
{
	struct os_mbuf om;
	struct ble_gatt_access_ctxt ctxt = { .om = &om };
	uint8_t adv[31];

	/* Activate: data ID 0x07, no operands, forged 8-byte auth. */
	om.len = 0;
	ctxt.op = BLE_GATT_ACCESS_OP_READ_CHR;
	(void) fmdn_access_beacon_actions(0, 0, &ctxt, NULL);
	om.data[0] = 0x07;
	om.data[1] = 8;
	memset(&om.data[2], STUB_MAC_BYTE, 8);
	om.len = 10;
	ctxt.op = BLE_GATT_ACCESS_OP_WRITE_CHR;
	assert(fmdn_access_beacon_actions(0, 0, &ctxt, NULL) == 0);
	fmdn_build_adv(adv);
	assert(adv[7] == 0x41);

	/* Deactivate: data ID 0x08 with the 8-byte EIK hash (the SHA stub returns 0x5A bytes). */
	om.len = 0;
	ctxt.op = BLE_GATT_ACCESS_OP_READ_CHR;
	(void) fmdn_access_beacon_actions(0, 0, &ctxt, NULL);
	om.data[0] = 0x08;
	om.data[1] = 16;
	memset(&om.data[2], STUB_MAC_BYTE, 8);
	memset(&om.data[10], 0x5A, 8);
	om.len = 18;
	ctxt.op = BLE_GATT_ACCESS_OP_WRITE_CHR;
	assert(fmdn_access_beacon_actions(0, 0, &ctxt, NULL) == 0);
	fmdn_build_adv(adv);
	assert(adv[7] == 0x40);
	printf("PASS: unwanted tracking protection flips the FHN frame 0x40 <-> 0x41.\n");
}

int main(int argc, char **argv)
{
	long iterations = (argc > 1) ? atol(argv[1]) : 300000;

	fast_pair_init();
	fmdn_init();
	dult_init();

	verify_utp_frame();

	fuzz_beacon_actions(iterations);
	fuzz_dult(iterations);
	fuzz_fast_pair(iterations);

	printf("PASS: %ld iterations each on Beacon Actions, DULT and Fast Pair writes, no memory "
	       "errors or failed asserts.\n", iterations);
	return 0;
}
