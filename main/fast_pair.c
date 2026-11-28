/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Google Fast Pair provider for a locator tag: the tag does not bond, so pairing is
 * key-based pairing followed directly by the account key write.
 */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "host/ble_hs.h"
#include "psa/crypto.h"

#include "fast_pair.h"
#include "fmdn.h"
#include "main.h"

static const char *TAG = "fast_pair";

#define NVS_KEY_ACCOUNT_KEY "account_key"

#define AES_BLOCK_LEN 16
#define KBP_REQUEST_LEN 16
#define KBP_PUBLIC_KEY_LEN 64
#define KBP_MSG_TYPE_REQUEST 0x00
#define KBP_MSG_TYPE_RESPONSE 0x01

/* The pairing key is dropped if the account key does not follow within this time. */
#define KBP_KEY_LIFETIME_US (10 * 1000000LL)
/* After this many undecryptable requests, all requests are refused for the lockout time. */
#define KBP_MAX_FAILURES 10
#define KBP_LOCKOUT_US (5 * 60 * 1000000LL)

#define ACCOUNT_KEY_FILTER_LEN 4
#define ACCOUNT_KEY_SALT_LEN 2

/* FE2C123x-8366-4814-8EB0-01DE32100BEA */
#define FAST_PAIR_CHARACTERISTIC_UUID(short_id) \
	BLE_UUID128_INIT(0xEA, 0x0B, 0x10, 0x32, 0xDE, 0x01, 0xB0, 0x8E, 0x14, 0x48, 0x66, 0x83, \
			 (short_id) & 0xFF, (short_id) >> 8, 0x2C, 0xFE)

static const ble_uuid16_t fast_pair_service_uuid = BLE_UUID16_INIT(0xFE2C);
static const ble_uuid128_t key_based_pairing_uuid = FAST_PAIR_CHARACTERISTIC_UUID(0x1234);
static const ble_uuid128_t passkey_uuid = FAST_PAIR_CHARACTERISTIC_UUID(0x1235);
static const ble_uuid128_t account_key_uuid = FAST_PAIR_CHARACTERISTIC_UUID(0x1236);
static const ble_uuid128_t beacon_actions_uuid = FAST_PAIR_CHARACTERISTIC_UUID(0x1238);
static const ble_uuid16_t device_info_service_uuid = BLE_UUID16_INIT(0x180A);
static const ble_uuid16_t firmware_revision_uuid = BLE_UUID16_INIT(0x2A26);

static uint8_t anti_spoofing_private_key[32];
static uint8_t account_key[FAST_PAIR_ACCOUNT_KEY_LEN];
static bool has_account_key;

/* The key agreed in key-based pairing, valid for one account key write on one connection.
 * ponytail: one pairing at a time; a second phone pairing at the same moment has to retry.
 */
static uint8_t pairing_key[AES_BLOCK_LEN];
static uint16_t pairing_key_conn_handle = BLE_HS_CONN_HANDLE_NONE;
static int64_t pairing_key_deadline_us;

static uint8_t kbp_failure_count;
static int64_t kbp_lockout_end_us;

static uint16_t key_based_pairing_handle;

void fast_pair_run_aes_ecb(const uint8_t *key, size_t key_len, const uint8_t *input,
			   uint8_t *output, size_t len, bool is_encrypt)
{
	psa_key_attributes_t key_attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t key_id;
	psa_status_t status;
	size_t output_len;

	psa_set_key_usage_flags(&key_attributes, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT);
	psa_set_key_algorithm(&key_attributes, PSA_ALG_ECB_NO_PADDING);
	psa_set_key_type(&key_attributes, PSA_KEY_TYPE_AES);
	psa_set_key_bits(&key_attributes, key_len * 8);

	status = psa_import_key(&key_attributes, key, key_len, &key_id);
	assert(status == PSA_SUCCESS);
	if (is_encrypt) {
		status = psa_cipher_encrypt(key_id, PSA_ALG_ECB_NO_PADDING, input, len, output, len,
					    &output_len);
	} else {
		status = psa_cipher_decrypt(key_id, PSA_ALG_ECB_NO_PADDING, input, len, output, len,
					    &output_len);
	}
	assert(status == PSA_SUCCESS && output_len == len);
	psa_destroy_key(key_id);
}

/* Step 1 of the Fast Pair procedure: ECDH on secp256r1 between our anti-spoofing private key and
 * the Seeker's public key, then the first 16 bytes of the SHA-256 of the shared secret.
 * Returns false when the Seeker's public key is not a valid point.
 */
static bool compute_anti_spoofing_aes_key(const uint8_t *private_key, const uint8_t *seeker_public_key,
					  uint8_t *aes_key)
{
	psa_key_attributes_t key_attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t key_id;
	psa_status_t status;
	uint8_t uncompressed_point[1 + KBP_PUBLIC_KEY_LEN];
	uint8_t shared_secret[32];
	uint8_t secret_hash[32];
	size_t output_len;

	psa_set_key_usage_flags(&key_attributes, PSA_KEY_USAGE_DERIVE);
	psa_set_key_algorithm(&key_attributes, PSA_ALG_ECDH);
	psa_set_key_type(&key_attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
	psa_set_key_bits(&key_attributes, 256);

	status = psa_import_key(&key_attributes, private_key, 32, &key_id);
	if (status != PSA_SUCCESS) {
		ESP_LOGE(TAG, "Anti-spoofing key import failed (status %d)", (int) status);
		return false;
	}

	uncompressed_point[0] = 0x04;
	memcpy(&uncompressed_point[1], seeker_public_key, KBP_PUBLIC_KEY_LEN);
	status = psa_raw_key_agreement(PSA_ALG_ECDH, key_id, uncompressed_point,
				       sizeof(uncompressed_point), shared_secret,
				       sizeof(shared_secret), &output_len);
	psa_destroy_key(key_id);
	if (status != PSA_SUCCESS) {
		return false;
	}

	status = psa_hash_compute(PSA_ALG_SHA_256, shared_secret, sizeof(shared_secret), secret_hash,
				  sizeof(secret_hash), &output_len);
	assert(status == PSA_SUCCESS);
	memcpy(aes_key, secret_hash, AES_BLOCK_LEN);

	return true;
}

/* The Bloom filter a Seeker checks to see whether this tag might hold one of its account keys. */
static void build_account_key_filter(const uint8_t *key, const uint8_t *salt, uint8_t *filter)
{
	uint8_t salted_key[FAST_PAIR_ACCOUNT_KEY_LEN + ACCOUNT_KEY_SALT_LEN];
	uint8_t salted_key_hash[32];
	size_t output_len;
	psa_status_t status;

	memcpy(salted_key, key, FAST_PAIR_ACCOUNT_KEY_LEN);
	memcpy(&salted_key[FAST_PAIR_ACCOUNT_KEY_LEN], salt, ACCOUNT_KEY_SALT_LEN);
	status = psa_hash_compute(PSA_ALG_SHA_256, salted_key, sizeof(salted_key), salted_key_hash,
				  sizeof(salted_key_hash), &output_len);
	assert(status == PSA_SUCCESS);

	memset(filter, 0, ACCOUNT_KEY_FILTER_LEN);
	for (size_t i = 0; i < sizeof(salted_key_hash); i += 4) {
		uint32_t hash_word = ((uint32_t) salted_key_hash[i] << 24) |
				     ((uint32_t) salted_key_hash[i + 1] << 16) |
				     ((uint32_t) salted_key_hash[i + 2] << 8) | salted_key_hash[i + 3];
		uint32_t bit_index = hash_word % (ACCOUNT_KEY_FILTER_LEN * 8);

		filter[bit_index / 8] |= 1 << (bit_index % 8);
	}
}

static int access_key_based_pairing(uint16_t conn_handle, uint16_t attr_handle,
				    struct ble_gatt_access_ctxt *ctxt, void *arg)
{
	uint8_t request[KBP_REQUEST_LEN + KBP_PUBLIC_KEY_LEN];
	uint16_t request_len;
	uint8_t candidate_key[AES_BLOCK_LEN];
	uint8_t raw_request[KBP_REQUEST_LEN];
	uint8_t raw_response[AES_BLOCK_LEN];
	uint8_t encrypted_response[AES_BLOCK_LEN];
	uint8_t current_address[6];
	struct ble_gap_conn_desc conn_desc;
	struct os_mbuf *notification;
	int64_t now_us = esp_timer_get_time();
	int rc;

	rc = ble_hs_mbuf_to_flat(ctxt->om, request, sizeof(request), &request_len);
	if (rc != 0 || (request_len != KBP_REQUEST_LEN && request_len != sizeof(request))) {
		return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
	}

	if (kbp_failure_count >= KBP_MAX_FAILURES) {
		if (now_us < kbp_lockout_end_us) {
			ESP_LOGW(TAG, "Key-based pairing refused: too many failed requests");
			return 0;
		}
		kbp_failure_count = 0;
	}

	/* The spec says to ignore requests that cannot be honoured, so they get a plain write
	 * response and no notification.
	 */
	if (request_len == sizeof(request)) {
		/* A public key means a first pairing, which is only allowed in pairing mode. */
		if (!tag_is_pairing_mode()) {
			ESP_LOGW(TAG, "Key-based pairing ignored: not in pairing mode");
			return 0;
		}
		if (!compute_anti_spoofing_aes_key(anti_spoofing_private_key, &request[KBP_REQUEST_LEN],
						   candidate_key)) {
			ESP_LOGW(TAG, "Key-based pairing ignored: invalid Seeker public key");
			return 0;
		}
	} else {
		if (!has_account_key) {
			ESP_LOGW(TAG, "Key-based pairing ignored: no account key stored");
			return 0;
		}
		memcpy(candidate_key, account_key, sizeof(candidate_key));
	}

	fast_pair_run_aes_ecb(candidate_key, sizeof(candidate_key), request, raw_request,
			      sizeof(raw_request), false);

	/* The request decrypted correctly only if it names the address the Seeker connected to.
	 * The spec writes addresses most significant byte first; NimBLE stores them reversed.
	 */
	rc = ble_gap_conn_find(conn_handle, &conn_desc);
	if (rc != 0) {
		return BLE_ATT_ERR_UNLIKELY;
	}
	for (size_t i = 0; i < sizeof(current_address); i++) {
		current_address[i] = conn_desc.our_ota_addr.val[sizeof(current_address) - 1 - i];
	}
	if (raw_request[0] != KBP_MSG_TYPE_REQUEST ||
	    memcmp(&raw_request[2], current_address, sizeof(current_address)) != 0) {
		kbp_failure_count++;
		if (kbp_failure_count >= KBP_MAX_FAILURES) {
			kbp_lockout_end_us = now_us + KBP_LOCKOUT_US;
		}
		ESP_LOGW(TAG, "Key-based pairing ignored: request did not decrypt (failure %d)",
			 kbp_failure_count);
		return 0;
	}
	kbp_failure_count = 0;

	memcpy(pairing_key, candidate_key, sizeof(pairing_key));
	pairing_key_conn_handle = conn_handle;
	pairing_key_deadline_us = now_us + KBP_KEY_LIFETIME_US;

	/* Always the plain response (table 1.3), even when the Seeker says it understands the
	 * extended one: that format belongs to the optional "BLE device" extension, which a locator
	 * tag does not implement, and a phone that gets it from this tag finds no address in it and
	 * abandons Find Hub provisioning. Everything after the address is random salt.
	 */
	esp_fill_random(raw_response, sizeof(raw_response));
	raw_response[0] = KBP_MSG_TYPE_RESPONSE;
	memcpy(&raw_response[1], current_address, sizeof(current_address));
	fast_pair_run_aes_ecb(pairing_key, sizeof(pairing_key), raw_response, encrypted_response,
			      sizeof(raw_response), true);

	notification = ble_hs_mbuf_from_flat(encrypted_response, sizeof(encrypted_response));
	rc = ble_gatts_notify_custom(conn_handle, key_based_pairing_handle, notification);
	if (rc != 0) {
		ESP_LOGE(TAG, "Key-based pairing response failed (rc %d)", rc);
		return BLE_ATT_ERR_UNLIKELY;
	}
	ESP_LOGI(TAG, "Key-based pairing accepted (request flags 0x%02x)", raw_request[1]);

	return 0;
}

static int access_passkey(uint16_t conn_handle, uint16_t attr_handle,
			  struct ble_gatt_access_ctxt *ctxt, void *arg)
{
	/* The passkey exchange belongs to Bluetooth bonding, which a locator tag does not do. The
	 * characteristic exists because the spec makes it mandatory; writes are ignored.
	 */
	ESP_LOGW(TAG, "Passkey write ignored: this tag does not bond");

	return 0;
}

static int access_account_key(uint16_t conn_handle, uint16_t attr_handle,
			      struct ble_gatt_access_ctxt *ctxt, void *arg)
{
	uint8_t encrypted_account_key[FAST_PAIR_ACCOUNT_KEY_LEN];
	uint8_t new_account_key[FAST_PAIR_ACCOUNT_KEY_LEN];
	uint16_t request_len;
	esp_err_t err;
	int rc;

	rc = ble_hs_mbuf_to_flat(ctxt->om, encrypted_account_key, sizeof(encrypted_account_key),
				 &request_len);
	if (rc != 0 || request_len != sizeof(encrypted_account_key)) {
		return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
	}

	if (pairing_key_conn_handle != conn_handle ||
	    esp_timer_get_time() > pairing_key_deadline_us) {
		ESP_LOGW(TAG, "Account key ignored: no key-based pairing on this connection");
		return 0;
	}

	fast_pair_run_aes_ecb(pairing_key, sizeof(pairing_key), encrypted_account_key,
			      new_account_key, sizeof(new_account_key), false);
	/* The pairing key is good for exactly one account key write. */
	pairing_key_conn_handle = BLE_HS_CONN_HANDLE_NONE;

	if (new_account_key[0] != 0x04) {
		ESP_LOGW(TAG, "Account key ignored: it does not start with 0x04");
		return 0;
	}
	if (has_account_key) {
		/* The first account key is the owner's and stays until a factory reset. */
		ESP_LOGI(TAG, "Account key ignored: the owner account key is already set");
		return 0;
	}

	err = nvs_set_blob(tag_nvs, NVS_KEY_ACCOUNT_KEY, new_account_key, sizeof(new_account_key));
	if (err == ESP_OK) {
		err = nvs_commit(tag_nvs);
	}
	if (err != ESP_OK) {
		ESP_LOGE(TAG, "Account key could not be saved (%s)", esp_err_to_name(err));
		return BLE_ATT_ERR_UNLIKELY;
	}
	memcpy(account_key, new_account_key, sizeof(account_key));
	has_account_key = true;
	ESP_LOGI(TAG, "Owner account key stored");
	tag_handle_account_key_written();

	return 0;
}

static int access_firmware_revision(uint16_t conn_handle, uint16_t attr_handle,
				    struct ble_gatt_access_ctxt *ctxt, void *arg)
{
	int rc;

	/* The firmware revision identifies the product, so once the tag is in Find Hub only a
	 * connection that already proved it knows a key may read it.
	 */
	if (fmdn_is_provisioned() && !fmdn_is_conn_authenticated(conn_handle)) {
		return BLE_ATT_ERR_INSUFFICIENT_AUTHOR;
	}

	rc = os_mbuf_append(ctxt->om, CONFIG_ESPTAG_FIRMWARE_REVISION,
			    strlen(CONFIG_ESPTAG_FIRMWARE_REVISION));

	return (rc == 0) ? 0 : BLE_ATT_ERR_INSUFFICIENT_RES;
}

/* The Model ID characteristic is left out on purpose, as in the nRF build: a locator tag must not
 * expose identifying information to unauthenticated readers.
 */
static const struct ble_gatt_svc_def gatt_services[] = {
	{
		.type = BLE_GATT_SVC_TYPE_PRIMARY,
		.uuid = &fast_pair_service_uuid.u,
		.characteristics = (struct ble_gatt_chr_def[]) {
			{
				.uuid = &key_based_pairing_uuid.u,
				.access_cb = access_key_based_pairing,
				.flags = BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_NOTIFY,
				.val_handle = &key_based_pairing_handle,
			},
			{
				.uuid = &passkey_uuid.u,
				.access_cb = access_passkey,
				.flags = BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_NOTIFY,
			},
			{
				.uuid = &account_key_uuid.u,
				.access_cb = access_account_key,
				.flags = BLE_GATT_CHR_F_WRITE,
			},
			{
				.uuid = &beacon_actions_uuid.u,
				.access_cb = fmdn_access_beacon_actions,
				.flags = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_WRITE |
					 BLE_GATT_CHR_F_NOTIFY,
				.val_handle = &fmdn_beacon_actions_handle,
			},
			{ 0 },
		},
	},
	{
		.type = BLE_GATT_SVC_TYPE_PRIMARY,
		.uuid = &device_info_service_uuid.u,
		.characteristics = (struct ble_gatt_chr_def[]) {
			{
				.uuid = &firmware_revision_uuid.u,
				.access_cb = access_firmware_revision,
				.flags = BLE_GATT_CHR_F_READ,
			},
			{ 0 },
		},
	},
	{ 0 },
};

bool fast_pair_has_account_key(void)
{
	return has_account_key;
}

const uint8_t *fast_pair_get_account_key(void)
{
	return account_key;
}

size_t fast_pair_build_adv(uint8_t *adv, bool is_discoverable)
{
	size_t adv_len = 0;

	/* Flags: LE general discoverable, BR/EDR not supported. */
	adv[adv_len++] = 0x02;
	adv[adv_len++] = 0x01;
	adv[adv_len++] = 0x06;

	if (is_discoverable) {
		/* Service data for 0xFE2C: the 24-bit model ID. */
		adv[adv_len++] = 0x06;
		adv[adv_len++] = 0x16;
		adv[adv_len++] = 0x2C;
		adv[adv_len++] = 0xFE;
		adv[adv_len++] = (FP_MODEL_ID >> 16) & 0xFF;
		adv[adv_len++] = (FP_MODEL_ID >> 8) & 0xFF;
		adv[adv_len++] = FP_MODEL_ID & 0xFF;
		/* TX power level, which the phone uses to gate the pairing prompt by distance. */
		adv[adv_len++] = 0x02;
		adv[adv_len++] = 0x0A;
		adv[adv_len++] = (uint8_t) CONFIG_ESPTAG_CALIBRATED_TX_POWER;
	} else {
		uint8_t salt[ACCOUNT_KEY_SALT_LEN];

		esp_fill_random(salt, sizeof(salt));
		/* Service data for 0xFE2C: account key filter and its salt. */
		adv[adv_len++] = 3 + 1 + 1 + ACCOUNT_KEY_FILTER_LEN + 1 + ACCOUNT_KEY_SALT_LEN;
		adv[adv_len++] = 0x16;
		adv[adv_len++] = 0x2C;
		adv[adv_len++] = 0xFE;
		adv[adv_len++] = 0x00; /* version and flags */
		/* Filter field, type 0b0010: recognise the tag but show no pairing prompt. */
		adv[adv_len++] = (ACCOUNT_KEY_FILTER_LEN << 4) | 0x02;
		build_account_key_filter(account_key, salt, &adv[adv_len]);
		adv_len += ACCOUNT_KEY_FILTER_LEN;
		adv[adv_len++] = (ACCOUNT_KEY_SALT_LEN << 4) | 0x01;
		memcpy(&adv[adv_len], salt, sizeof(salt));
		adv_len += sizeof(salt);
	}

	return adv_len;
}

void fast_pair_handle_disconnect(uint16_t conn_handle)
{
	if (pairing_key_conn_handle == conn_handle) {
		pairing_key_conn_handle = BLE_HS_CONN_HANDLE_NONE;
	}
}

void fast_pair_init(void)
{
	size_t account_key_len = sizeof(account_key);
	int rc;

	for (size_t i = 0; i < sizeof(anti_spoofing_private_key); i++) {
		unsigned int key_byte;

		rc = sscanf(&FP_ANTI_SPOOFING_KEY_HEX[i * 2], "%2x", &key_byte);
		assert(rc == 1);
		anti_spoofing_private_key[i] = key_byte;
	}

	has_account_key = (nvs_get_blob(tag_nvs, NVS_KEY_ACCOUNT_KEY, account_key,
					&account_key_len) == ESP_OK) &&
			  (account_key_len == sizeof(account_key));

	rc = ble_gatts_count_cfg(gatt_services);
	assert(rc == 0);
	rc = ble_gatts_add_svcs(gatt_services);
	assert(rc == 0);
}

void fast_pair_check_crypto(void)
{
	/* Test vectors from developers.google.com/nearby/fast-pair/specifications/appendix/cryptotestcases */
	static const uint8_t aes_input[] = {0xF3, 0x0F, 0x4E, 0x78, 0x6C, 0x59, 0xA7, 0xBB,
					    0xF3, 0x87, 0x3B, 0x5A, 0x49, 0xBA, 0x97, 0xEA};
	static const uint8_t aes_key[] = {0xA0, 0xBA, 0xF0, 0xBB, 0x95, 0x1F, 0xF7, 0xB6,
					  0xCF, 0x5E, 0x3F, 0x45, 0x61, 0xC3, 0x32, 0x1D};
	static const uint8_t aes_expected[] = {0xAC, 0x9A, 0x16, 0xF0, 0x95, 0x3A, 0x3F, 0x22,
					       0x3D, 0xD1, 0x0C, 0xF5, 0x36, 0xE0, 0x9E, 0x9C};
	static const uint8_t bob_private_key[] = {
		0x02, 0xB4, 0x37, 0xB0, 0xED, 0xD6, 0xBB, 0xD4, 0x29, 0x06, 0x4A, 0x4E,
		0x52, 0x9F, 0xCB, 0xF1, 0xC4, 0x8D, 0x0D, 0x62, 0x49, 0x24, 0xD5, 0x92,
		0x27, 0x4B, 0x7E, 0xD8, 0x11, 0x93, 0xD7, 0x63};
	static const uint8_t alice_public_key[] = {
		0x36, 0xAC, 0x68, 0x2C, 0x50, 0x82, 0x15, 0x66, 0x8F, 0xBE, 0xFE, 0x24,
		0x7D, 0x01, 0xD5, 0xEB, 0x96, 0xE6, 0x31, 0x8E, 0x85, 0x5B, 0x2D, 0x64,
		0xB5, 0x19, 0x5D, 0x38, 0xEE, 0x7E, 0x37, 0xBE, 0x18, 0x38, 0xC0, 0xB9,
		0x48, 0xC3, 0xF7, 0x55, 0x20, 0xE0, 0x7E, 0x70, 0xF0, 0x72, 0x91, 0x41,
		0x9A, 0xCE, 0x2D, 0x28, 0x14, 0x3C, 0x5A, 0xDB, 0x2D, 0xBD, 0x98, 0xEE,
		0x3C, 0x8E, 0x4F, 0xBF};
	static const uint8_t ecdh_aes_key_expected[] = {0xB0, 0x7F, 0x1F, 0x17, 0xC2, 0x36, 0xCB, 0xD3,
							0x35, 0x23, 0xC5, 0x15, 0xF3, 0x50, 0xAE, 0x57};
	static const uint8_t filter_account_key[] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
						     0x99, 0x00, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
	static const uint8_t filter_salt[] = {0xC7, 0xC8};
	static const uint8_t filter_expected[] = {0x02, 0x0C, 0x80, 0x2A};
	uint8_t aes_output[AES_BLOCK_LEN];
	uint8_t ecdh_aes_key[AES_BLOCK_LEN];
	uint8_t filter[ACCOUNT_KEY_FILTER_LEN];
	bool is_point_valid;

	fast_pair_run_aes_ecb(aes_key, sizeof(aes_key), aes_input, aes_output, sizeof(aes_input), true);
	assert(memcmp(aes_output, aes_expected, sizeof(aes_expected)) == 0);
	fast_pair_run_aes_ecb(aes_key, sizeof(aes_key), aes_expected, aes_output, sizeof(aes_input),
			      false);
	assert(memcmp(aes_output, aes_input, sizeof(aes_input)) == 0);

	is_point_valid = compute_anti_spoofing_aes_key(bob_private_key, alice_public_key, ecdh_aes_key);
	assert(is_point_valid);
	assert(memcmp(ecdh_aes_key, ecdh_aes_key_expected, sizeof(ecdh_aes_key_expected)) == 0);

	build_account_key_filter(filter_account_key, filter_salt, filter);
	assert(memcmp(filter, filter_expected, sizeof(filter_expected)) == 0);
}
