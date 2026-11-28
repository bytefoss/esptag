/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * DULT Accessory Non-Owner Service. All multi-byte characteristic fields are little-endian, as the
 * spec requires (section 3.11.1).
 */
#include <stdio.h>
#include <string.h>

#include "esp_log.h"
#include "esp_timer.h"
#include "host/ble_hs.h"

#include "dult.h"
#include "fmdn.h"
#include "main.h"

static const char *TAG = "dult";

/* Service 15190001-12F4-C226-88ED-2AC5579F2A85, characteristic 8E0C0001-1D68-FB92-BF61-48377421680E. */
static const ble_uuid128_t anos_service_uuid =
	BLE_UUID128_INIT(0x85, 0x2A, 0x9F, 0x57, 0xC5, 0x2A, 0xED, 0x88, 0x26, 0xC2, 0xF4, 0x12,
			 0x01, 0x00, 0x19, 0x15);
static const ble_uuid128_t anos_characteristic_uuid =
	BLE_UUID128_INIT(0x0E, 0x68, 0x21, 0x74, 0x37, 0x48, 0x61, 0xBF, 0x92, 0xFB, 0x68, 0x1D,
			 0x01, 0x00, 0x0C, 0x8E);

/* Accessory information opcodes (table 4). The response opcode is the request opcode | 0x0800. */
#define OPCODE_GET_PRODUCT_DATA 0x0003
#define OPCODE_GET_MANUFACTURER_NAME 0x0004
#define OPCODE_GET_MODEL_NAME 0x0005
#define OPCODE_GET_ACCESSORY_CATEGORY 0x0006
#define OPCODE_GET_PROTOCOL_VERSION 0x0007
#define OPCODE_GET_ACCESSORY_CAPABILITIES 0x0008
#define OPCODE_GET_NETWORK_ID 0x0009
#define OPCODE_GET_FIRMWARE_VERSION 0x000A
#define OPCODE_RESPONSE_FLAG 0x0800

/* Non-owner control opcodes (table 18). */
#define OPCODE_SOUND_START 0x0300
#define OPCODE_SOUND_STOP 0x0301
#define OPCODE_COMMAND_RESPONSE 0x0302
#define OPCODE_SOUND_COMPLETED 0x0303
#define OPCODE_GET_IDENTIFIER 0x0404

/* Command_Response status values (table 19). */
#define RESPONSE_STATUS_SUCCESS 0x0000
#define RESPONSE_STATUS_INVALID_STATE 0x0001
#define RESPONSE_STATUS_INVALID_COMMAND 0xFFFF

/* Accessory category (section 4): a locator tag. */
#define ACCESSORY_CATEGORY_LOCATION_TRACKER 1
/* Network ID for Google's Find Hub (Find Hub DULT guidelines). */
#define NETWORK_ID_GOOGLE 0x02
/* Accessory capabilities (table 11): bit 0, supports play sound. */
#define ACCESSORY_CAPABILITY_PLAY_SOUND 0x01
/* Protocol implementation version 1.0.0 (section 3.12.1.5), little-endian. */
#define PROTOCOL_IMPLEMENTATION_VERSION 0x00010000

#define PRODUCT_DATA_LEN 8
#define SOUND_DURATION_MS 12000

static uint16_t anos_value_handle;

static bool is_sounding;
static uint16_t sound_conn_handle = BLE_HS_CONN_HANDLE_NONE;
static int64_t sound_deadline_us;

static void send_indication(uint16_t conn_handle, uint16_t response_opcode, const uint8_t *operand,
			    size_t operand_len)
{
	uint8_t response[2 + 64];
	struct os_mbuf *indication;
	int rc;

	response[0] = response_opcode & 0xFF;
	response[1] = response_opcode >> 8;
	if (operand_len > 0) {
		memcpy(&response[2], operand, operand_len);
	}

	indication = ble_hs_mbuf_from_flat(response, 2 + operand_len);
	rc = ble_gatts_indicate_custom(conn_handle, anos_value_handle, indication);
	if (rc != 0) {
		ESP_LOGW(TAG, "Indication 0x%04x not sent (rc %d)", response_opcode, rc);
	}
}

static void send_command_response(uint16_t conn_handle, uint16_t command_opcode, uint16_t status)
{
	uint8_t operand[4] = {command_opcode & 0xFF, command_opcode >> 8, status & 0xFF, status >> 8};

	send_indication(conn_handle, OPCODE_COMMAND_RESPONSE, operand, sizeof(operand));
}

bool dult_is_sounding(void)
{
	return is_sounding;
}

static void stop_sound(void)
{
	is_sounding = false;
	/* Sound_Completed tells the phone the sound has finished (section 3.13.4.1). */
	if (sound_conn_handle != BLE_HS_CONN_HANDLE_NONE) {
		send_indication(sound_conn_handle, OPCODE_SOUND_COMPLETED, NULL, 0);
	}
	sound_conn_handle = BLE_HS_CONN_HANDLE_NONE;
}

void dult_stop_sound_by_button(void)
{
	if (!is_sounding) {
		return;
	}
	ESP_LOGI(TAG, "DULT sound stopped: button");
	stop_sound();
}

/* Driven from the UI tick so the sound needs no timer of its own. */
void dult_tick(void)
{
	if (is_sounding && esp_timer_get_time() > sound_deadline_us) {
		ESP_LOGI(TAG, "DULT sound finished");
		stop_sound();
	}
}

static void parse_firmware_version(uint8_t *operand)
{
	unsigned int major = 0, minor = 0, revision = 0;

	sscanf(CONFIG_ESPTAG_FIRMWARE_REVISION, "%u.%u.%u", &major, &minor, &revision);
	/* Little-endian uint32: byte 0 revision, byte 1 minor, bytes 2-3 major (section 3.12.1.8). */
	operand[0] = revision;
	operand[1] = minor;
	operand[2] = major & 0xFF;
	operand[3] = major >> 8;
}

static int access_anos(uint16_t conn_handle, uint16_t attr_handle, struct ble_gatt_access_ctxt *ctxt,
		       void *arg)
{
	uint8_t request[16];
	uint16_t request_len;
	uint16_t opcode;
	uint8_t operand[64];
	int rc;

	if (ctxt->op != BLE_GATT_ACCESS_OP_WRITE_CHR) {
		return BLE_ATT_ERR_UNLIKELY;
	}

	rc = ble_hs_mbuf_to_flat(ctxt->om, request, sizeof(request), &request_len);
	if (rc != 0 || request_len < 2) {
		return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
	}
	opcode = request[0] | ((uint16_t) request[1] << 8);

	switch (opcode) {
	case OPCODE_GET_PRODUCT_DATA:
		/* The 24-bit model ID, zero-padded to 8 bytes, most significant byte first. */
		memset(operand, 0, PRODUCT_DATA_LEN);
		operand[5] = (FP_MODEL_ID >> 16) & 0xFF;
		operand[6] = (FP_MODEL_ID >> 8) & 0xFF;
		operand[7] = FP_MODEL_ID & 0xFF;
		send_indication(conn_handle, opcode | OPCODE_RESPONSE_FLAG, operand, PRODUCT_DATA_LEN);
		break;
	case OPCODE_GET_MANUFACTURER_NAME:
		send_indication(conn_handle, opcode | OPCODE_RESPONSE_FLAG,
				(const uint8_t *) CONFIG_ESPTAG_MANUFACTURER_NAME,
				strlen(CONFIG_ESPTAG_MANUFACTURER_NAME));
		break;
	case OPCODE_GET_MODEL_NAME:
		send_indication(conn_handle, opcode | OPCODE_RESPONSE_FLAG,
				(const uint8_t *) CONFIG_ESPTAG_MODEL_NAME,
				strlen(CONFIG_ESPTAG_MODEL_NAME));
		break;
	case OPCODE_GET_ACCESSORY_CATEGORY:
		memset(operand, 0, 8);
		operand[0] = ACCESSORY_CATEGORY_LOCATION_TRACKER;
		send_indication(conn_handle, opcode | OPCODE_RESPONSE_FLAG, operand, 8);
		break;
	case OPCODE_GET_PROTOCOL_VERSION: {
		uint32_t version = PROTOCOL_IMPLEMENTATION_VERSION;
		uint8_t version_bytes[4] = {version, version >> 8, version >> 16, version >> 24};

		send_indication(conn_handle, opcode | OPCODE_RESPONSE_FLAG, version_bytes, 4);
		break;
	}
	case OPCODE_GET_ACCESSORY_CAPABILITIES: {
		uint8_t capabilities[4] = {ACCESSORY_CAPABILITY_PLAY_SOUND, 0, 0, 0};

		send_indication(conn_handle, opcode | OPCODE_RESPONSE_FLAG, capabilities, 4);
		break;
	}
	case OPCODE_GET_NETWORK_ID:
		operand[0] = NETWORK_ID_GOOGLE;
		send_indication(conn_handle, opcode | OPCODE_RESPONSE_FLAG, operand, 1);
		break;
	case OPCODE_GET_FIRMWARE_VERSION:
		parse_firmware_version(operand);
		send_indication(conn_handle, opcode | OPCODE_RESPONSE_FLAG, operand, 4);
		break;
	case OPCODE_SOUND_START:
		if (is_sounding) {
			send_command_response(conn_handle, opcode, RESPONSE_STATUS_INVALID_STATE);
			break;
		}
		is_sounding = true;
		sound_conn_handle = conn_handle;
		sound_deadline_us = esp_timer_get_time() + (int64_t) SOUND_DURATION_MS * 1000;
		ESP_LOGI(TAG, "DULT sound started");
		send_command_response(conn_handle, opcode, RESPONSE_STATUS_SUCCESS);
		break;
	case OPCODE_SOUND_STOP:
		if (!is_sounding || sound_conn_handle != conn_handle) {
			send_command_response(conn_handle, opcode, RESPONSE_STATUS_INVALID_STATE);
			break;
		}
		ESP_LOGI(TAG, "DULT sound stopped: phone request");
		send_command_response(conn_handle, opcode, RESPONSE_STATUS_SUCCESS);
		stop_sound();
		break;
	case OPCODE_GET_IDENTIFIER:
		/* Reading the identifier over BLE needs the identifier-read state, entered by a
		 * physical action. That belongs with recovery/ID mode, not built yet.
		 * ponytail: refuse for now; add with the identifier-read state.
		 */
		send_command_response(conn_handle, opcode, RESPONSE_STATUS_INVALID_COMMAND);
		break;
	default:
		ESP_LOGW(TAG, "Unknown DULT opcode 0x%04x", opcode);
		send_command_response(conn_handle, opcode, RESPONSE_STATUS_INVALID_COMMAND);
		break;
	}

	return 0;
}

static const struct ble_gatt_svc_def anos_services[] = {
	{
		.type = BLE_GATT_SVC_TYPE_PRIMARY,
		.uuid = &anos_service_uuid.u,
		.characteristics = (struct ble_gatt_chr_def[]) {
			{
				.uuid = &anos_characteristic_uuid.u,
				.access_cb = access_anos,
				.flags = BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_INDICATE,
				.val_handle = &anos_value_handle,
			},
			{ 0 },
		},
	},
	{ 0 },
};

void dult_init(void)
{
	int rc;

	rc = ble_gatts_count_cfg(anos_services);
	assert(rc == 0);
	rc = ble_gatts_add_svcs(anos_services);
	assert(rc == 0);
}
