/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Find Hub Network beacon. Section names in comments refer to the FHN accessory specification.
 */
#include <assert.h>
#include <string.h>

#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "host/ble_hs.h"
#include "psa/crypto.h"
#include "secp160r1.h"

#include "fast_pair.h"
#include "fmdn.h"
#include "main.h"

static const char *TAG = "fmdn";

#define NVS_KEY_EIK "eik"
#define NVS_KEY_CLOCK "clock"

#define EIK_LEN 32
#define EID_LEN 20
#define NONCE_LEN 8
#define AUTH_LEN 8
#define DERIVED_KEY_LEN 8
#define ROTATION_EXPONENT 10
#define PROTOCOL_MAJOR_VERSION 0x01

/* Beacon Actions data IDs (tables 2 to 5). */
#define DATA_ID_READ_PARAMETERS 0x00
#define DATA_ID_READ_PROVISIONING_STATE 0x01
#define DATA_ID_SET_EIK 0x02
#define DATA_ID_CLEAR_EIK 0x03
#define DATA_ID_READ_EIK 0x04
#define DATA_ID_RING 0x05
#define DATA_ID_READ_RINGING_STATE 0x06
#define DATA_ID_ACTIVATE_UTP 0x07
#define DATA_ID_DEACTIVATE_UTP 0x08

/* GATT error codes (table 7). */
#define ERR_UNAUTHENTICATED 0x80
#define ERR_INVALID_VALUE 0x81
#define ERR_NO_USER_CONSENT 0x82

/* Suffixes that turn the ephemeral identity key into the single-purpose keys. */
#define KEY_SUFFIX_RING 0x02
#define KEY_SUFFIX_UTP 0x03

/* Unwanted tracking protection control flag (table 5): ringing is not authenticated while active. */
#define UTP_FLAG_SKIP_RING_AUTH 0x01

#define PROVISIONING_STATE_EIK_SET 0x01
#define PROVISIONING_STATE_OWNER_KEY 0x02

/* Ringing. The nRF build reports three ringing components with volume selection, and Find Hub
 * accepts that for this model ID, so the ESP32 build reports the same.
 */
#define RING_COMPONENT_COUNT 3
#define RING_COMPONENTS_ALL 0x07
#define RING_REQUEST_ALL 0xFF
#define RING_VOLUME_SELECTION_AVAILABLE 0x01
#define RING_MAX_TIMEOUT_DS 6000
#define RING_STATE_STARTED 0x00
#define RING_STATE_STOPPED_TIMEOUT 0x02
#define RING_STATE_STOPPED_BUTTON 0x03
#define RING_STATE_STOPPED_GATT 0x04

/* Hashed flags (bits referenced most significant first): bits 5-6 battery level, bit 7 (the least
 * significant, value 0x01) is set in unwanted tracking protection mode.
 * ponytail: the tag is USB powered for now, so it always reports "normal battery". Replace with
 * a real measurement when it runs from a battery.
 */
#define HASHED_FLAGS_BATTERY_NORMAL 0x02
#define HASHED_FLAGS_TRACKING_PROTECTION 0x01

#define MAX_REQUEST_LEN 64
#define MAX_ADDITIONAL_LEN 40
#define CONN_COUNT CONFIG_BT_NIMBLE_MAX_CONNECTIONS

uint16_t fmdn_beacon_actions_handle;

static uint8_t ephemeral_identity_key[EIK_LEN];
static bool is_provisioned;
static bool is_clock_synced;
/* Beacon clock in seconds = this offset + seconds since boot. */
static uint32_t clock_offset_s;

static uint8_t current_eid[EID_LEN];
static uint8_t current_hashed_flags;

/* The nonce handed out by the last read, valid for one write on that connection.
 * ponytail: one outstanding nonce; two phones talking at the same moment make one of them retry.
 */
static uint8_t pending_nonce[NONCE_LEN];
static uint16_t pending_nonce_conn_handle = BLE_HS_CONN_HANDLE_NONE;

static uint16_t authenticated_conn_handles[CONN_COUNT];

static uint8_t ringing_components;
static int64_t ring_deadline_us;
static uint8_t ring_nonce[NONCE_LEN];
static uint16_t ring_conn_handle = BLE_HS_CONN_HANDLE_NONE;

/* Unwanted tracking protection ("separated state"): the FHN frame type flips to 0x41 and the BLE
 * address is held for 24 h so a non-owner's phone can detect a tag travelling with them.
 */
static bool tracking_protection_active;
static bool skip_ring_auth;

static void compute_sha256(const uint8_t *message, size_t message_len, uint8_t *hash)
{
	size_t hash_len;
	psa_status_t status;

	status = psa_hash_compute(PSA_ALG_SHA_256, message, message_len, hash, 32, &hash_len);
	assert(status == PSA_SUCCESS);
}

static void compute_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *message,
				size_t message_len, uint8_t *mac)
{
	psa_key_attributes_t key_attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t key_id;
	psa_status_t status;
	size_t mac_len;

	psa_set_key_usage_flags(&key_attributes, PSA_KEY_USAGE_SIGN_MESSAGE);
	psa_set_key_algorithm(&key_attributes, PSA_ALG_HMAC(PSA_ALG_SHA_256));
	psa_set_key_type(&key_attributes, PSA_KEY_TYPE_HMAC);
	psa_set_key_bits(&key_attributes, key_len * 8);

	status = psa_import_key(&key_attributes, key, key_len, &key_id);
	assert(status == PSA_SUCCESS);
	status = psa_mac_compute(key_id, PSA_ALG_HMAC(PSA_ALG_SHA_256), message, message_len, mac, 32,
				 &mac_len);
	assert(status == PSA_SUCCESS);
	psa_destroy_key(key_id);
}

/* Ring key = first 8 bytes of SHA256(EIK || 0x02); the recovery and tracking keys differ only in
 * the suffix.
 */
static void derive_key(uint8_t key_suffix, uint8_t *derived_key)
{
	uint8_t suffixed_eik[EIK_LEN + 1];
	uint8_t suffixed_eik_hash[32];

	memcpy(suffixed_eik, ephemeral_identity_key, EIK_LEN);
	suffixed_eik[EIK_LEN] = key_suffix;
	compute_sha256(suffixed_eik, sizeof(suffixed_eik), suffixed_eik_hash);
	memcpy(derived_key, suffixed_eik_hash, DERIVED_KEY_LEN);
}

/* "Ephemeral identifier (EID) computation": AES-256 of the clock window under the EIK gives a
 * 256-bit number r'; r = r' mod n; the identifier is the x coordinate of r * G on secp160r1.
 * Also returns the least significant byte of SHA256(r), which masks the hashed flags.
 */
static void compute_eid(const uint8_t *eik, uint32_t clock_s, uint8_t *eid, uint8_t *r_hash_lsb)
{
	uint32_t window_start_s = clock_s & ~((1UL << ROTATION_EXPONENT) - 1);
	uint8_t clock_block[32];
	uint8_t random_number[32];
	uint8_t r[EID_LEN];
	uint8_t r_hash[32];
	int is_r_valid;

	memset(&clock_block[0], 0xFF, 11);
	clock_block[11] = ROTATION_EXPONENT;
	clock_block[12] = window_start_s >> 24;
	clock_block[13] = window_start_s >> 16;
	clock_block[14] = window_start_s >> 8;
	clock_block[15] = window_start_s;
	memset(&clock_block[16], 0x00, 11);
	memcpy(&clock_block[27], &clock_block[11], 5);

	fast_pair_run_aes_ecb(eik, EIK_LEN, clock_block, random_number, sizeof(clock_block), true);
	is_r_valid = secp160r1_multiply_base_point(random_number, r, eid);
	assert(is_r_valid);

	/* "r should be aligned to the curve's size": its low 160 bits. */
	compute_sha256(r, sizeof(r), r_hash);
	*r_hash_lsb = r_hash[31];
}

uint32_t fmdn_get_clock(void)
{
	return clock_offset_s + (uint32_t) (esp_timer_get_time() / 1000000);
}

void fmdn_save_clock(void)
{
	esp_err_t err = nvs_set_u32(tag_nvs, NVS_KEY_CLOCK, fmdn_get_clock());

	if (err == ESP_OK) {
		err = nvs_commit(tag_nvs);
	}
	if (err != ESP_OK) {
		ESP_LOGW(TAG, "Clock could not be saved (%s)", esp_err_to_name(err));
	}
}

void fmdn_update_eid(void)
{
	uint8_t r_hash_lsb;

	compute_eid(ephemeral_identity_key, fmdn_get_clock(), current_eid, &r_hash_lsb);
	current_hashed_flags = (HASHED_FLAGS_BATTERY_NORMAL |
				(tracking_protection_active ? HASHED_FLAGS_TRACKING_PROTECTION : 0)) ^
			       r_hash_lsb;
}

size_t fmdn_build_adv(uint8_t *adv)
{
	size_t adv_len = 0;

	/* Table 16: FHN frame for a 160-bit curve. */
	adv[adv_len++] = 0x02;
	adv[adv_len++] = 0x01;
	adv[adv_len++] = 0x06;
	adv[adv_len++] = 0x19;
	adv[adv_len++] = 0x16;
	adv[adv_len++] = 0xAA;
	adv[adv_len++] = 0xFE;
	/* Frame type 0x41 in unwanted tracking protection mode, 0x40 otherwise (tables 16, spec UTP). */
	adv[adv_len++] = tracking_protection_active ? 0x41 : 0x40;
	memcpy(&adv[adv_len], current_eid, EID_LEN);
	adv_len += EID_LEN;
	adv[adv_len++] = current_hashed_flags;

	return adv_len;
}

bool fmdn_is_provisioned(void)
{
	return is_provisioned;
}

bool fmdn_is_clock_synced(void)
{
	return is_clock_synced;
}

bool fmdn_is_ringing(void)
{
	return ringing_components != 0;
}

bool fmdn_is_tracking_protection_active(void)
{
	return tracking_protection_active;
}

bool fmdn_is_conn_authenticated(uint16_t conn_handle)
{
	for (size_t i = 0; i < CONN_COUNT; i++) {
		if (authenticated_conn_handles[i] == conn_handle) {
			return true;
		}
	}

	return false;
}

static void mark_conn_authenticated(uint16_t conn_handle)
{
	if (fmdn_is_conn_authenticated(conn_handle)) {
		return;
	}
	for (size_t i = 0; i < CONN_COUNT; i++) {
		if (authenticated_conn_handles[i] == BLE_HS_CONN_HANDLE_NONE) {
			authenticated_conn_handles[i] = conn_handle;
			return;
		}
	}
}

/* Authentication segment of a request or response: the first 8 bytes of
 * HMAC-SHA256(key, version || nonce || data ID || data length || additional data [|| 0x01]).
 * Responses carry the trailing 0x01.
 */
static void compute_auth_segment(const uint8_t *key, size_t key_len, const uint8_t *nonce,
				 uint8_t data_id, const uint8_t *additional, size_t additional_len,
				 bool is_response, uint8_t *auth)
{
	uint8_t message[1 + NONCE_LEN + 2 + MAX_ADDITIONAL_LEN + 1];
	uint8_t mac[32];
	size_t message_len = 0;

	assert(additional_len <= MAX_ADDITIONAL_LEN);
	message[message_len++] = PROTOCOL_MAJOR_VERSION;
	memcpy(&message[message_len], nonce, NONCE_LEN);
	message_len += NONCE_LEN;
	message[message_len++] = data_id;
	message[message_len++] = AUTH_LEN + additional_len;
	if (additional_len > 0) {
		memcpy(&message[message_len], additional, additional_len);
		message_len += additional_len;
	}
	if (is_response) {
		message[message_len++] = 0x01;
	}

	compute_hmac_sha256(key, key_len, message, message_len, mac);
	memcpy(auth, mac, AUTH_LEN);
}

/* Table 6: notify data ID, length, authentication segment and additional data. */
static void send_response(uint16_t conn_handle, uint8_t data_id, const uint8_t *key, size_t key_len,
			  const uint8_t *nonce, const uint8_t *additional, size_t additional_len)
{
	uint8_t response[2 + AUTH_LEN + MAX_ADDITIONAL_LEN];
	struct os_mbuf *notification;
	int rc;

	response[0] = data_id;
	response[1] = AUTH_LEN + additional_len;
	compute_auth_segment(key, key_len, nonce, data_id, additional, additional_len, true,
			     &response[2]);
	if (additional_len > 0) {
		memcpy(&response[2 + AUTH_LEN], additional, additional_len);
	}

	notification = ble_hs_mbuf_from_flat(response, 2 + AUTH_LEN + additional_len);
	rc = ble_gatts_notify_custom(conn_handle, fmdn_beacon_actions_handle, notification);
	if (rc != 0) {
		ESP_LOGW(TAG, "Beacon Actions response 0x%02x not sent (rc %d)", data_id, rc);
	}
}

static uint16_t get_ring_remaining_ds(void)
{
	int64_t remaining_us = ring_deadline_us - esp_timer_get_time();

	if (ringing_components == 0 || remaining_us <= 0) {
		return 0;
	}

	return (uint16_t) (remaining_us / 100000);
}

/* "Ring operation": the notification is authenticated with the ring key and the nonce of the
 * request that started the ringing, and goes to the connection that sent that request.
 */
static void notify_ring_state(uint8_t ring_state)
{
	uint8_t ring_key[DERIVED_KEY_LEN];
	uint16_t remaining_ds = get_ring_remaining_ds();
	uint8_t additional[4] = {ring_state, ringing_components, remaining_ds >> 8, remaining_ds & 0xFF};

	if (ring_conn_handle == BLE_HS_CONN_HANDLE_NONE) {
		return;
	}
	derive_key(KEY_SUFFIX_RING, ring_key);
	send_response(ring_conn_handle, DATA_ID_RING, ring_key, sizeof(ring_key), ring_nonce,
		      additional, sizeof(additional));
}

/* Driven from the UI tick so ringing needs no timer of its own. */
void fmdn_tick(void)
{
	if (ringing_components != 0 && esp_timer_get_time() > ring_deadline_us) {
		ESP_LOGI(TAG, "Ringing stopped: timeout");
		ringing_components = 0;
		notify_ring_state(RING_STATE_STOPPED_TIMEOUT);
	}
}

void fmdn_stop_ringing_by_button(void)
{
	if (ringing_components == 0) {
		return;
	}
	ESP_LOGI(TAG, "Ringing stopped: button");
	ringing_components = 0;
	notify_ring_state(RING_STATE_STOPPED_BUTTON);
}

/* True when the 8-byte hash in the request equals SHA256(EIK || nonce), which proves the Seeker
 * knows the current ephemeral identity key.
 */
static bool is_eik_hash_valid(const uint8_t *eik_hash, const uint8_t *nonce)
{
	uint8_t eik_and_nonce[EIK_LEN + NONCE_LEN];
	uint8_t expected_hash[32];

	memcpy(eik_and_nonce, ephemeral_identity_key, EIK_LEN);
	memcpy(&eik_and_nonce[EIK_LEN], nonce, NONCE_LEN);
	compute_sha256(eik_and_nonce, sizeof(eik_and_nonce), expected_hash);

	return memcmp(eik_hash, expected_hash, AUTH_LEN) == 0;
}

static int handle_request(uint16_t conn_handle, const uint8_t *request, uint16_t request_len)
{
	uint8_t data_id;
	const uint8_t *request_auth;
	const uint8_t *additional;
	size_t additional_len;
	uint8_t nonce[NONCE_LEN];
	uint8_t expected_auth[AUTH_LEN];
	uint8_t ring_key[DERIVED_KEY_LEN];
	uint8_t utp_key[DERIVED_KEY_LEN];
	bool auth_required = true;
	const uint8_t *auth_key;
	size_t auth_key_len;

	/* The largest legitimate request is Set EIK (32-byte key + 8-byte hash), so anything with a
	 * longer additional-data section is malformed. This bound must hold before the data reaches
	 * compute_auth_segment, whose message buffer is sized for MAX_ADDITIONAL_LEN.
	 */
	if (request_len < 2 + AUTH_LEN || request[1] != request_len - 2 ||
	    request_len - 2 - AUTH_LEN > MAX_ADDITIONAL_LEN) {
		return ERR_INVALID_VALUE;
	}
	data_id = request[0];
	request_auth = &request[2];
	additional = &request[2 + AUTH_LEN];
	additional_len = request_len - 2 - AUTH_LEN;

	/* A nonce is good for one request, even if that request fails. */
	if (pending_nonce_conn_handle != conn_handle) {
		return ERR_UNAUTHENTICATED;
	}
	memcpy(nonce, pending_nonce, sizeof(nonce));
	pending_nonce_conn_handle = BLE_HS_CONN_HANDLE_NONE;

	switch (data_id) {
	case DATA_ID_READ_PARAMETERS:
	case DATA_ID_READ_PROVISIONING_STATE:
	case DATA_ID_SET_EIK:
	case DATA_ID_CLEAR_EIK:
		/* Provisioning requests prove knowledge of the (only) account key. */
		if (!fast_pair_has_account_key()) {
			return ERR_UNAUTHENTICATED;
		}
		auth_key = fast_pair_get_account_key();
		auth_key_len = FAST_PAIR_ACCOUNT_KEY_LEN;
		break;
	case DATA_ID_READ_EIK:
		/* Reading the key back needs the recovery mode, which arrives with stage 2. */
		return ERR_NO_USER_CONSENT;
	case DATA_ID_RING:
	case DATA_ID_READ_RINGING_STATE:
		if (!is_provisioned) {
			return ERR_UNAUTHENTICATED;
		}
		derive_key(KEY_SUFFIX_RING, ring_key);
		auth_key = ring_key;
		auth_key_len = sizeof(ring_key);
		/* In unwanted tracking protection mode with the skip-auth flag, a ring request from
		 * any non-owner is honoured so a stranger can make the tag sound (spec UTP + Ring).
		 */
		if (tracking_protection_active && skip_ring_auth) {
			auth_required = false;
		}
		break;
	case DATA_ID_ACTIVATE_UTP:
	case DATA_ID_DEACTIVATE_UTP:
		if (!is_provisioned) {
			return ERR_UNAUTHENTICATED;
		}
		derive_key(KEY_SUFFIX_UTP, utp_key);
		auth_key = utp_key;
		auth_key_len = sizeof(utp_key);
		break;
	default:
		return ERR_INVALID_VALUE;
	}

	compute_auth_segment(auth_key, auth_key_len, nonce, data_id, additional, additional_len, false,
			     expected_auth);
	if (auth_required && memcmp(request_auth, expected_auth, AUTH_LEN) != 0) {
		ESP_LOGW(TAG, "Beacon Actions request 0x%02x failed authentication", data_id);
		return ERR_UNAUTHENTICATED;
	}
	mark_conn_authenticated(conn_handle);
	ESP_LOGI(TAG, "Beacon Actions request 0x%02x authenticated", data_id);

	switch (data_id) {
	case DATA_ID_READ_PARAMETERS: {
		uint32_t clock_s = fmdn_get_clock();
		uint8_t parameters[16] = {
			(uint8_t) CONFIG_ESPTAG_CALIBRATED_TX_POWER,
			clock_s >> 24, clock_s >> 16, clock_s >> 8, clock_s,
			0x00, /* curve: SECP160R1 */
			RING_COMPONENT_COUNT,
			RING_VOLUME_SELECTION_AVAILABLE,
			/* the rest is zero padding up to one AES block */
		};
		uint8_t encrypted_parameters[16];

		if (additional_len != 0) {
			return ERR_INVALID_VALUE;
		}
		fast_pair_run_aes_ecb(auth_key, auth_key_len, parameters, encrypted_parameters,
				      sizeof(parameters), true);
		send_response(conn_handle, data_id, auth_key, auth_key_len, nonce, encrypted_parameters,
			      sizeof(encrypted_parameters));

		/* The phone now knows our clock, so the resync advertising can stop. */
		if (!is_clock_synced) {
			ESP_LOGI(TAG, "Clock read by the phone (clock %lu s)", (unsigned long) clock_s);
			is_clock_synced = true;
			tag_update_advertising();
		}
		return 0;
	}
	case DATA_ID_READ_PROVISIONING_STATE: {
		uint8_t provisioning_state[1 + EID_LEN];
		size_t provisioning_state_len = 1;

		if (additional_len != 0) {
			return ERR_INVALID_VALUE;
		}
		/* Only the owner account key is stored, so any authenticated request is the owner's. */
		provisioning_state[0] = PROVISIONING_STATE_OWNER_KEY;
		if (is_provisioned) {
			provisioning_state[0] |= PROVISIONING_STATE_EIK_SET;
			memcpy(&provisioning_state[1], current_eid, EID_LEN);
			provisioning_state_len += EID_LEN;
		}
		send_response(conn_handle, data_id, auth_key, auth_key_len, nonce, provisioning_state,
			      provisioning_state_len);
		return 0;
	}
	case DATA_ID_SET_EIK: {
		esp_err_t err;

		/* A new key for a provisioned tag must come with proof of the current key. */
		if (is_provisioned) {
			if (additional_len != EIK_LEN + AUTH_LEN) {
				return ERR_UNAUTHENTICATED;
			}
			if (!is_eik_hash_valid(&additional[EIK_LEN], nonce)) {
				return ERR_UNAUTHENTICATED;
			}
		} else if (additional_len != EIK_LEN) {
			return (additional_len == EIK_LEN + AUTH_LEN) ? ERR_UNAUTHENTICATED :
									ERR_INVALID_VALUE;
		}

		fast_pair_run_aes_ecb(auth_key, auth_key_len, additional, ephemeral_identity_key,
				      EIK_LEN, false);
		err = nvs_set_blob(tag_nvs, NVS_KEY_EIK, ephemeral_identity_key, EIK_LEN);
		if (err == ESP_OK) {
			err = nvs_commit(tag_nvs);
		}
		if (err != ESP_OK) {
			ESP_LOGE(TAG, "Ephemeral identity key could not be saved (%s)",
				 esp_err_to_name(err));
			return BLE_ATT_ERR_UNLIKELY;
		}
		is_provisioned = true;
		/* Provisioning happens with the phone connected, so it has just read our clock. */
		is_clock_synced = true;
		fmdn_save_clock();
		fmdn_update_eid();
		ESP_LOGI(TAG, "Ephemeral identity key set: the tag is provisioned");
		send_response(conn_handle, data_id, auth_key, auth_key_len, nonce, NULL, 0);
		tag_handle_provisioned();
		return 0;
	}
	case DATA_ID_CLEAR_EIK:
		if (!is_provisioned || additional_len != AUTH_LEN ||
		    !is_eik_hash_valid(additional, nonce)) {
			return ERR_UNAUTHENTICATED;
		}
		ESP_LOGI(TAG, "Ephemeral identity key cleared by the owner");
		send_response(conn_handle, data_id, auth_key, auth_key_len, nonce, NULL, 0);
		/* "If the ephemeral identity key is cleared, the device should perform a factory
		 * reset." The delay lets the response reach the phone first.
		 */
		tag_schedule_factory_reset(2000);
		return 0;
	case DATA_ID_RING: {
		uint8_t ring_request;
		uint16_t timeout_ds;

		if (additional_len != 4) {
			return ERR_INVALID_VALUE;
		}
		ring_request = additional[0];
		timeout_ds = ((uint16_t) additional[1] << 8) | additional[2];

		memcpy(ring_nonce, nonce, sizeof(ring_nonce));
		ring_conn_handle = conn_handle;

		if (ring_request == 0x00) {
			ESP_LOGI(TAG, "Ringing stopped: request from the phone");
			ringing_components = 0;
			notify_ring_state(RING_STATE_STOPPED_GATT);
			return 0;
		}
		if (timeout_ds == 0 || timeout_ds > RING_MAX_TIMEOUT_DS) {
			return ERR_INVALID_VALUE;
		}
		ringing_components = (ring_request == RING_REQUEST_ALL) ? RING_COMPONENTS_ALL :
									  (ring_request & RING_COMPONENTS_ALL);
		if (ringing_components == 0) {
			return ERR_INVALID_VALUE;
		}
		ring_deadline_us = esp_timer_get_time() + (int64_t) timeout_ds * 100000;
		ESP_LOGI(TAG, "Ringing started for %u ds (components 0x%02x, volume %u)", timeout_ds,
			 ringing_components, additional[3]);
		notify_ring_state(RING_STATE_STARTED);
		return 0;
	}
	case DATA_ID_READ_RINGING_STATE: {
		uint16_t remaining_ds = get_ring_remaining_ds();
		uint8_t ringing_state[3] = {ringing_components, remaining_ds >> 8, remaining_ds & 0xFF};

		if (additional_len != 0) {
			return ERR_INVALID_VALUE;
		}
		send_response(conn_handle, data_id, auth_key, auth_key_len, nonce, ringing_state,
			      sizeof(ringing_state));
		return 0;
	}
	case DATA_ID_ACTIVATE_UTP:
		/* Optional 1-byte control flags; an empty section is allowed and means no flags. */
		if (additional_len > 1) {
			return ERR_INVALID_VALUE;
		}
		skip_ring_auth = (additional_len == 1) && (additional[0] & UTP_FLAG_SKIP_RING_AUTH);
		tracking_protection_active = true;
		ESP_LOGI(TAG, "Unwanted tracking protection activated (skip ring auth: %s)",
			 skip_ring_auth ? "yes" : "no");
		send_response(conn_handle, data_id, auth_key, auth_key_len, nonce, NULL, 0);
		fmdn_update_eid();
		tag_handle_tracking_protection_changed();
		return 0;
	case DATA_ID_DEACTIVATE_UTP:
		/* Deactivation also proves knowledge of the current ephemeral identity key. */
		if (additional_len != AUTH_LEN || !is_eik_hash_valid(additional, nonce)) {
			return ERR_UNAUTHENTICATED;
		}
		tracking_protection_active = false;
		skip_ring_auth = false;
		ESP_LOGI(TAG, "Unwanted tracking protection deactivated");
		send_response(conn_handle, data_id, auth_key, auth_key_len, nonce, NULL, 0);
		fmdn_update_eid();
		tag_handle_tracking_protection_changed();
		return 0;
	default:
		return ERR_INVALID_VALUE;
	}
}

int fmdn_access_beacon_actions(uint16_t conn_handle, uint16_t attr_handle,
			       struct ble_gatt_access_ctxt *ctxt, void *arg)
{
	uint8_t request[MAX_REQUEST_LEN];
	uint16_t request_len;
	int rc;

	if (ctxt->op == BLE_GATT_ACCESS_OP_READ_CHR) {
		/* "Authentication": every read hands out the protocol version and a fresh nonce. */
		uint8_t challenge[1 + NONCE_LEN] = {PROTOCOL_MAJOR_VERSION};

		esp_fill_random(pending_nonce, sizeof(pending_nonce));
		pending_nonce_conn_handle = conn_handle;
		memcpy(&challenge[1], pending_nonce, NONCE_LEN);
		rc = os_mbuf_append(ctxt->om, challenge, sizeof(challenge));

		return (rc == 0) ? 0 : BLE_ATT_ERR_INSUFFICIENT_RES;
	}

	rc = ble_hs_mbuf_to_flat(ctxt->om, request, sizeof(request), &request_len);
	if (rc != 0) {
		return ERR_INVALID_VALUE;
	}
	rc = handle_request(conn_handle, request, request_len);
	if (rc != 0) {
		ESP_LOGW(TAG, "Beacon Actions request 0x%02x rejected (error 0x%02x)", request[0], rc);
	}

	return rc;
}

void fmdn_handle_disconnect(uint16_t conn_handle)
{
	if (pending_nonce_conn_handle == conn_handle) {
		pending_nonce_conn_handle = BLE_HS_CONN_HANDLE_NONE;
	}
	/* Ringing carries on after the phone disconnects; only the notifications stop. */
	if (ring_conn_handle == conn_handle) {
		ring_conn_handle = BLE_HS_CONN_HANDLE_NONE;
	}
	for (size_t i = 0; i < CONN_COUNT; i++) {
		if (authenticated_conn_handles[i] == conn_handle) {
			authenticated_conn_handles[i] = BLE_HS_CONN_HANDLE_NONE;
		}
	}
}

void fmdn_init(void)
{
	size_t eik_len = sizeof(ephemeral_identity_key);

	is_provisioned = (nvs_get_blob(tag_nvs, NVS_KEY_EIK, ephemeral_identity_key, &eik_len) ==
			  ESP_OK) && (eik_len == sizeof(ephemeral_identity_key));
	/* A missing clock means a fresh tag, which counts from zero. */
	(void) nvs_get_u32(tag_nvs, NVS_KEY_CLOCK, &clock_offset_s);
	/* "Recovery from power loss": time passed while the tag was off, so the phone must read the
	 * clock again before it can predict our identifiers.
	 */
	is_clock_synced = !is_provisioned;

	for (size_t i = 0; i < CONN_COUNT; i++) {
		authenticated_conn_handles[i] = BLE_HS_CONN_HANDLE_NONE;
	}
}

void fmdn_check_eid(void)
{
	/* Vector computed independently (pure Python curve arithmetic + OpenSSL AES) for
	 * EIK = 00 01 .. 1F and clock 0x12345678.
	 */
	static const uint8_t eid_expected[EID_LEN] = {
		0xE2, 0x21, 0x35, 0x5B, 0x8B, 0xA1, 0xD8, 0xFE, 0xA8, 0xA2,
		0x04, 0x48, 0xCB, 0x05, 0x5E, 0x7D, 0xF6, 0x32, 0xE4, 0x9F};
	uint8_t eik[EIK_LEN];
	uint8_t eid[EID_LEN];
	uint8_t r_hash_lsb;

	uint8_t eid_other[EID_LEN];

	for (size_t i = 0; i < sizeof(eik); i++) {
		eik[i] = i;
	}
	compute_eid(eik, 0x12345678, eid, &r_hash_lsb);
	assert(memcmp(eid, eid_expected, sizeof(eid_expected)) == 0);
	assert(r_hash_lsb == 0xF6);

	/* The identifier must be constant across a whole 1024 s window and change at the boundary,
	 * which is what keeps a tag findable yet unlinkable. Compare the start and end of one window,
	 * then the first second of the next.
	 */
	uint32_t window_start = 0x12345678 & ~((uint32_t) FMDN_ROTATION_PERIOD_S - 1);

	compute_eid(eik, window_start, eid, &r_hash_lsb);
	compute_eid(eik, window_start + FMDN_ROTATION_PERIOD_S - 1, eid_other, &r_hash_lsb);
	assert(memcmp(eid, eid_other, sizeof(eid)) == 0);
	compute_eid(eik, window_start + FMDN_ROTATION_PERIOD_S, eid_other, &r_hash_lsb);
	assert(memcmp(eid, eid_other, sizeof(eid)) != 0);
}
