/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * esptag for ESP32: a Google Fast Pair locator tag that registers in Find Hub.
 *
 * This file owns the tag's state: boot, advertising, identifier rotation, the button and LED,
 * and factory reset. All of it runs on the NimBLE host task (GATT callbacks and callouts), so
 * no locking is needed.
 */
#include <assert.h>
#include <string.h>

#include "driver/gpio.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_system.h"
#include "host/ble_hs.h"
#include "host/util/util.h"
#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "nvs_flash.h"
#include "psa/crypto.h"
#include "services/gap/ble_svc_gap.h"
#include "services/gatt/ble_svc_gatt.h"

#include "fast_pair.h"
#include "dult.h"
#include "fmdn.h"
#include "main.h"

static const char *TAG = "esptag";

/* Names the flash area holding the account key, identity key and clock. Don't change it once tags are
 * provisioned in the field: a different namespace reads as unprovisioned and drops them out of Find Hub.
 */
#define NVS_NAMESPACE "esptag"
/* Set by a factory reset so that the next boot does not start advertising for pairing at once. */
#define NVS_KEY_STAY_QUIET "stay_quiet"

#define ADV_INSTANCE_FMDN 0
#define ADV_INSTANCE_FAST_PAIR 1

/* "After provisioning, the Provider is expected to advertise FHN frames at least once every 2 s." */
#define FMDN_ADV_INTERVAL_MS 2000
#define FAST_PAIR_DISCOVERABLE_ADV_INTERVAL_MS 100
#define FAST_PAIR_NOT_DISCOVERABLE_ADV_INTERVAL_MS 250

/* "If the Provider was paired, but FHN wasn't provisioned within 5 minutes, revert to factory." */
#define PROVISIONING_TIMEOUT_MS (5 * 60 * 1000)
/* The rotation point is randomised by 1 to 204 seconds after the clock window boundary. */
#define ROTATION_MAX_RANDOM_DELAY_S 204
#define CLOCK_SAVE_INTERVAL_MS (10 * 60 * 1000)
/* In unwanted tracking protection mode the BLE address is held for 24 h (the identifier still
 * rotates every window), so a non-owner's phone can recognise the tag over that span.
 */
#define UTP_ADDRESS_HOLD_MS (24 * 60 * 60 * 1000)

#define UI_TICK_MS 50
/* Holding the button warns (fast LED blink) at 10 s, then resets at 13 s. Releasing during the
 * warning window cancels, so an accidental long press does not silently wipe Find Hub.
 */
#define FACTORY_RESET_WARN_TICKS (10000 / UI_TICK_MS)
#define FACTORY_RESET_HOLD_TICKS (13000 / UI_TICK_MS)

/* LED blink periods in UI ticks (one tick = 50 ms); each state's pattern is chosen in handle_ui_tick. */
#define PAIRING_BLINK_TICKS (500 / UI_TICK_MS)
#define PROVISIONING_BLINK_TICKS (200 / UI_TICK_MS)
#define HEARTBEAT_PERIOD_TICKS (3000 / UI_TICK_MS)
#define RING_PERIOD_TICKS (1000 / UI_TICK_MS)

#ifdef CONFIG_ESPTAG_LED_ACTIVE_LOW
#define LED_ON_LEVEL 0
#else
#define LED_ON_LEVEL 1
#endif

nvs_handle_t tag_nvs;

static bool is_pairing_mode;
/* Both advertising sets share one random address, which changes together with the identifier. */
static ble_addr_t adv_address;

/* The one timer the app owns. NimBLE's callout pool is small and mostly spoken for by the host, so
 * every other deadline below is a timestamp this tick checks rather than a timer of its own.
 * A deadline of 0 means inactive.
 */
static struct ble_npl_callout ui_callout;
static int64_t rotation_deadline_us;
static int64_t provisioning_deadline_us;
static int64_t factory_reset_deadline_us;
static int64_t clock_save_deadline_us;
/* While in tracking-protection mode, the address is not regenerated until this time. */
static int64_t address_hold_until_us;

static int handle_gap_event(struct ble_gap_event *event, void *arg);

static int64_t deadline_in_ms(uint32_t delay_ms)
{
	return esp_timer_get_time() + (int64_t) delay_ms * 1000;
}

bool tag_is_pairing_mode(void)
{
	return is_pairing_mode;
}

/* A fresh non-resolvable private address. The spec allows it for Find Hub frames on locator tags
 * that do not bond, and it is one of the two random address kinds NimBLE accepts per set.
 */
static void generate_adv_address(void)
{
	int rc = ble_hs_id_gen_rnd(1, &adv_address);

	assert(rc == 0);
}

static void stop_all_advertising(void)
{
#if CONFIG_BT_NIMBLE_EXT_ADV
	(void) ble_gap_ext_adv_stop(ADV_INSTANCE_FMDN);
	(void) ble_gap_ext_adv_stop(ADV_INSTANCE_FAST_PAIR);
#else
	(void) ble_gap_adv_stop();
#endif
}

#if CONFIG_BT_NIMBLE_EXT_ADV
/* ESP32-C6 and other Bluetooth 5 parts: the Find Hub and Fast Pair frames run as two concurrent
 * extended-advertising sets, each with its own address.
 */
static void start_adv_instance(uint8_t instance, uint32_t interval_ms, const uint8_t *adv, size_t adv_len)
{
	struct ble_gap_ext_adv_params adv_params = {
		/* Legacy PDUs, so phones without Bluetooth 5 can still see the tag. */
		.legacy_pdu = 1,
		.connectable = 1,
		.scannable = 1,
		.own_addr_type = BLE_OWN_ADDR_RANDOM,
		.primary_phy = BLE_HCI_LE_PHY_1M,
		.secondary_phy = BLE_HCI_LE_PHY_1M,
		.tx_power = CONFIG_ESPTAG_TX_POWER_DBM,
		.sid = instance,
		.itvl_min = interval_ms * 1000 / 625,
		.itvl_max = interval_ms * 1000 / 625,
	};
	struct os_mbuf *adv_data;
	int rc;

	rc = ble_gap_ext_adv_configure(instance, &adv_params, NULL, handle_gap_event, NULL);
	if (rc == 0) {
		rc = ble_gap_ext_adv_set_addr(instance, &adv_address);
	}
	if (rc == 0) {
		adv_data = ble_hs_mbuf_from_flat(adv, adv_len);
		rc = (adv_data != NULL) ? ble_gap_ext_adv_set_data(instance, adv_data) : BLE_HS_ENOMEM;
	}
	if (rc == 0) {
		rc = ble_gap_ext_adv_start(instance, 0, 0);
	}
	if (rc != 0) {
		/* Expected while every connection slot is taken; a disconnect retries it. */
		ESP_LOGW(TAG, "Advertising set %d not started (rc %d)", instance, rc);
	}
}

void tag_update_advertising(void)
{
	bool is_provisioned = fmdn_is_provisioned();
	bool has_account_key = fast_pair_has_account_key();
	/* Fast Pair frames are discoverable (model ID) only while a fresh tag is in pairing mode.
	 * Once the account key is written they carry the account key filter instead, so that the
	 * owner's phone can find the tag again: first to provision it for Find Hub, which the phone
	 * does on a new connection after the user agrees, and later to re-read the clock after a
	 * power loss.
	 */
	bool is_fast_pair_wanted = is_provisioned ? !fmdn_is_clock_synced() :
						    (is_pairing_mode || has_account_key);
	uint8_t adv[BLE_HS_ADV_MAX_SZ];
	size_t adv_len;

	if (!is_provisioned) {
		(void) ble_gap_ext_adv_stop(ADV_INSTANCE_FMDN);
	} else if (!ble_gap_ext_adv_active(ADV_INSTANCE_FMDN)) {
		adv_len = fmdn_build_adv(adv);
		start_adv_instance(ADV_INSTANCE_FMDN, FMDN_ADV_INTERVAL_MS, adv, adv_len);
	}

	if (!is_fast_pair_wanted) {
		(void) ble_gap_ext_adv_stop(ADV_INSTANCE_FAST_PAIR);
	} else if (!ble_gap_ext_adv_active(ADV_INSTANCE_FAST_PAIR)) {
		adv_len = fast_pair_build_adv(adv, !has_account_key);
		start_adv_instance(ADV_INSTANCE_FAST_PAIR,
				   has_account_key ? FAST_PAIR_NOT_DISCOVERABLE_ADV_INTERVAL_MS :
						     FAST_PAIR_DISCOVERABLE_ADV_INTERVAL_MS,
				   adv, adv_len);
	}
}
#else
/* Classic ESP32 (Bluetooth 4.2, no extended advertising): one legacy advertiser carries a single
 * frame at a time. A provisioned tag advertises Find Hub, except right after a power loss when it
 * advertises the Fast Pair account-key filter so the owner's phone can reconnect and resync the
 * clock. The frames never need to run at once here, since a provisioned tag is not discoverable.
 */
static void start_legacy_adv(const uint8_t *adv, size_t adv_len, bool discoverable, uint32_t interval_ms)
{
	struct ble_gap_adv_params adv_params = {
		.conn_mode = BLE_GAP_CONN_MODE_UND,
		.disc_mode = discoverable ? BLE_GAP_DISC_MODE_GEN : BLE_GAP_DISC_MODE_NON,
		.itvl_min = interval_ms * 1000 / 625,
		.itvl_max = interval_ms * 1000 / 625,
	};
	int rc;

	rc = ble_hs_id_set_rnd(adv_address.val);
	if (rc == 0) {
		rc = ble_gap_adv_set_data(adv, adv_len);
	}
	if (rc == 0) {
		rc = ble_gap_adv_start(BLE_OWN_ADDR_RANDOM, NULL, BLE_HS_FOREVER, &adv_params,
				       handle_gap_event, NULL);
	}
	if (rc != 0) {
		/* Expected while a connection is up; a disconnect retries it. */
		ESP_LOGW(TAG, "Legacy advertising not started (rc %d)", rc);
	}
}

void tag_update_advertising(void)
{
	uint8_t adv[BLE_HS_ADV_MAX_SZ];
	size_t adv_len;

	(void) ble_gap_adv_stop();

	if (fmdn_is_provisioned() && fmdn_is_clock_synced()) {
		adv_len = fmdn_build_adv(adv);
		start_legacy_adv(adv, adv_len, false, FMDN_ADV_INTERVAL_MS);
	} else if (fmdn_is_provisioned()) {
		adv_len = fast_pair_build_adv(adv, false);
		start_legacy_adv(adv, adv_len, false, FAST_PAIR_NOT_DISCOVERABLE_ADV_INTERVAL_MS);
	} else if (is_pairing_mode) {
		adv_len = fast_pair_build_adv(adv, true);
		start_legacy_adv(adv, adv_len, true, FAST_PAIR_DISCOVERABLE_ADV_INTERVAL_MS);
	} else if (fast_pair_has_account_key()) {
		adv_len = fast_pair_build_adv(adv, false);
		start_legacy_adv(adv, adv_len, false, FAST_PAIR_NOT_DISCOVERABLE_ADV_INTERVAL_MS);
	}
}
#endif

static void schedule_rotation(void)
{
	uint32_t seconds_to_window_end = FMDN_ROTATION_PERIOD_S - (fmdn_get_clock() % FMDN_ROTATION_PERIOD_S);
	uint32_t random_delay_s = 1 + (esp_random() % ROTATION_MAX_RANDOM_DELAY_S);

	rotation_deadline_us = deadline_in_ms((seconds_to_window_end + random_delay_s) * 1000);
}

/* "ID rotation": the identifier, the Fast Pair payload and the address change together — except in
 * tracking-protection mode, where the identifier keeps rotating but the address is held for 24 h.
 */
static void handle_rotation(void)
{
	bool rotate_address = true;

	if (!fmdn_is_provisioned()) {
		rotation_deadline_us = 0;
		return;
	}
	if (fmdn_is_tracking_protection_active() && esp_timer_get_time() < address_hold_until_us) {
		rotate_address = false;
	}

	stop_all_advertising();
	if (rotate_address) {
		generate_adv_address();
		if (fmdn_is_tracking_protection_active()) {
			address_hold_until_us = deadline_in_ms(UTP_ADDRESS_HOLD_MS);
		}
	}
	fmdn_update_eid();
	tag_update_advertising();
	schedule_rotation();
	ESP_LOGI(TAG, "Identifier rotated%s (clock %lu s)", rotate_address ? " with the address" : "",
		 (unsigned long) fmdn_get_clock());
}

/* Unwanted tracking protection toggled over GATT: flip the frame type now, and fix or release the
 * address. The new frame takes effect once the current connection drops, like the FHN frame does.
 */
void tag_handle_tracking_protection_changed(void)
{
	generate_adv_address();
	address_hold_until_us = fmdn_is_tracking_protection_active() ?
					deadline_in_ms(UTP_ADDRESS_HOLD_MS) : 0;
	stop_all_advertising();
	tag_update_advertising();
}

static void perform_factory_reset(void)
{
	ESP_LOGW(TAG, "Factory reset: erasing all keys and restarting");
	(void) nvs_erase_all(tag_nvs);
	(void) nvs_set_u8(tag_nvs, NVS_KEY_STAY_QUIET, 1);
	(void) nvs_commit(tag_nvs);
	esp_restart();
}

void tag_schedule_factory_reset(uint32_t delay_ms)
{
	factory_reset_deadline_us = deadline_in_ms(delay_ms);
}

void tag_handle_account_key_written(void)
{
	is_pairing_mode = false;
	/* Restart advertising so the Fast Pair frame switches from the model ID to the account key
	 * filter. The address stays the same: "after the Provider is paired, it shouldn't change its
	 * MAC address until FHN is provisioned or until 5 minutes pass".
	 */
	stop_all_advertising();
	tag_update_advertising();
	provisioning_deadline_us = deadline_in_ms(PROVISIONING_TIMEOUT_MS);
}

void tag_handle_provisioned(void)
{
	provisioning_deadline_us = 0;
	schedule_rotation();
	/* The Find Hub frames start when this connection ends: "the new ephemeral identity key takes
	 * effect immediately after the BLE connection is terminated".
	 */
}

static void handle_short_press(void)
{
	if (fmdn_is_ringing() || dult_is_sounding()) {
		fmdn_stop_ringing_by_button();
		dult_stop_sound_by_button();
	} else if (!fmdn_is_provisioned() && !fast_pair_has_account_key()) {
		is_pairing_mode = !is_pairing_mode;
		ESP_LOGI(TAG, "Pairing mode %s", is_pairing_mode ? "on" : "off");
		tag_update_advertising();
	}
}

static void handle_ui_tick(struct ble_npl_event *event)
{
	static uint32_t pressed_ticks;
	static uint32_t tick_count;
	int64_t now_us = esp_timer_get_time();
	bool is_led_on;

	tick_count++;

	/* All of the app's non-UI timing rides on this tick (see the deadline fields above). A
	 * factory reset reboots, so it is checked first and the rest is skipped once it fires.
	 */
	if (factory_reset_deadline_us != 0 && now_us >= factory_reset_deadline_us) {
		perform_factory_reset();
	}
	if (provisioning_deadline_us != 0 && now_us >= provisioning_deadline_us) {
		provisioning_deadline_us = 0;
		ESP_LOGW(TAG, "Not provisioned within 5 minutes of pairing");
		perform_factory_reset();
	}
	if (rotation_deadline_us != 0 && now_us >= rotation_deadline_us) {
		handle_rotation();
	}
	if (clock_save_deadline_us != 0 && now_us >= clock_save_deadline_us) {
		fmdn_save_clock();
		clock_save_deadline_us = deadline_in_ms(CLOCK_SAVE_INTERVAL_MS);
	}
	fmdn_tick();
	dult_tick();

	if (gpio_get_level(CONFIG_ESPTAG_BUTTON_GPIO) == 0) {
		pressed_ticks++;
		if (pressed_ticks == FACTORY_RESET_WARN_TICKS) {
			ESP_LOGW(TAG, "Hold to factory reset in 3 s; release now to cancel");
		}
		if (pressed_ticks == FACTORY_RESET_HOLD_TICKS) {
			perform_factory_reset();
		}
	} else {
		/* A release before the warning is a short press; releasing during the warning window
		 * cancels the reset and does nothing.
		 */
		if (pressed_ticks > 0 && pressed_ticks < FACTORY_RESET_WARN_TICKS) {
			handle_short_press();
		}
		pressed_ticks = 0;
	}

	uint32_t ring_phase = tick_count % RING_PERIOD_TICKS;
	uint32_t heartbeat_phase = tick_count % HEARTBEAT_PERIOD_TICKS;

	if (pressed_ticks >= FACTORY_RESET_WARN_TICKS) {
		is_led_on = tick_count % 2;                 /* fast strobe: reset imminent, release to cancel */
	} else if (fmdn_is_ringing() || dult_is_sounding()) {
		is_led_on = ring_phase < 2 || (ring_phase >= 4 && ring_phase < 6); /* double-pulse: find me */
	} else if (is_pairing_mode) {
		is_led_on = (tick_count / PAIRING_BLINK_TICKS) % 2;       /* slow blink: ready to pair */
	} else if (fast_pair_has_account_key() && !fmdn_is_provisioned()) {
		is_led_on = (tick_count / PROVISIONING_BLINK_TICKS) % 2;  /* medium blink: Find Hub setup */
	} else if (fmdn_is_provisioned()) {
		is_led_on = heartbeat_phase == 0 || heartbeat_phase == 2; /* double-flash heartbeat: tracked */
	} else {
		is_led_on = false;                          /* idle and unprovisioned: off */
	}
	gpio_set_level(CONFIG_ESPTAG_LED_GPIO, is_led_on ? LED_ON_LEVEL : !LED_ON_LEVEL);

	ble_npl_callout_reset(&ui_callout, ble_npl_time_ms_to_ticks32(UI_TICK_MS));
}

static int handle_gap_event(struct ble_gap_event *event, void *arg)
{
	switch (event->type) {
	case BLE_GAP_EVENT_CONNECT:
		ESP_LOGI(TAG, "Connection %s (status %d)",
			 event->connect.status == 0 ? "established" : "failed", event->connect.status);
		tag_update_advertising();
		break;
	case BLE_GAP_EVENT_DISCONNECT:
		ESP_LOGI(TAG, "Disconnected (reason 0x%x)", event->disconnect.reason);
		fast_pair_handle_disconnect(event->disconnect.conn.conn_handle);
		fmdn_handle_disconnect(event->disconnect.conn.conn_handle);
		tag_update_advertising();
		break;
	case BLE_GAP_EVENT_ADV_COMPLETE:
		/* A connectable set stops when a phone connects to it; start it again for the next. */
		tag_update_advertising();
		break;
	default:
		break;
	}

	return 0;
}

static void handle_host_sync(void)
{
	struct ble_npl_eventq *host_eventq = nimble_port_get_dflt_eventq();
	uint8_t is_staying_quiet = 0;

	ble_npl_callout_init(&ui_callout, host_eventq, handle_ui_tick, NULL);

	/* An account key without an identity key means the tag lost power inside the 5-minute
	 * provisioning window (or the keys are inconsistent): start over from factory state.
	 */
	if (fast_pair_has_account_key() != fmdn_is_provisioned()) {
		ESP_LOGW(TAG, "Account key and provisioning state do not match");
		perform_factory_reset();
	}

	generate_adv_address();
	if (fmdn_is_provisioned()) {
		fmdn_update_eid();
		schedule_rotation();
		ESP_LOGI(TAG, "Provisioned: advertising Find Hub frames (clock %lu s)",
			 (unsigned long) fmdn_get_clock());
	} else {
		/* A fresh tag is ready to pair as soon as it powers up, except right after a factory
		 * reset: "the Provider shouldn't start advertising Fast Pair right away".
		 */
		(void) nvs_get_u8(tag_nvs, NVS_KEY_STAY_QUIET, &is_staying_quiet);
		if (is_staying_quiet) {
			(void) nvs_erase_key(tag_nvs, NVS_KEY_STAY_QUIET);
			(void) nvs_commit(tag_nvs);
			ESP_LOGI(TAG, "Factory reset done: press the button to enter pairing mode");
		} else {
			is_pairing_mode = true;
			ESP_LOGI(TAG, "Not provisioned: pairing mode on");
		}
	}

	tag_update_advertising();
	clock_save_deadline_us = deadline_in_ms(CLOCK_SAVE_INTERVAL_MS);
	ble_npl_callout_reset(&ui_callout, ble_npl_time_ms_to_ticks32(UI_TICK_MS));
}

static void run_host_task(void *param)
{
	nimble_port_run();
	nimble_port_freertos_deinit();
}

void app_main(void)
{
	esp_err_t err;

	err = nvs_flash_init();
	if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
		ESP_ERROR_CHECK(nvs_flash_erase());
		err = nvs_flash_init();
	}
	ESP_ERROR_CHECK(err);
	ESP_ERROR_CHECK(nvs_open(NVS_NAMESPACE, NVS_READWRITE, &tag_nvs));

	ESP_ERROR_CHECK(psa_crypto_init() == PSA_SUCCESS ? ESP_OK : ESP_FAIL);
	fast_pair_check_crypto();
	fmdn_check_eid();
	ESP_LOGI(TAG, "Crypto self-check passed");

	gpio_reset_pin(CONFIG_ESPTAG_BUTTON_GPIO);
	gpio_set_direction(CONFIG_ESPTAG_BUTTON_GPIO, GPIO_MODE_INPUT);
	gpio_set_pull_mode(CONFIG_ESPTAG_BUTTON_GPIO, GPIO_PULLUP_ONLY);
	gpio_reset_pin(CONFIG_ESPTAG_LED_GPIO);
	gpio_set_direction(CONFIG_ESPTAG_LED_GPIO, GPIO_MODE_OUTPUT);

	ESP_ERROR_CHECK(nimble_port_init());
	ble_hs_cfg.sync_cb = handle_host_sync;
	ble_svc_gap_init();
	ble_svc_gatt_init();
	fast_pair_init();
	fmdn_init();
	dult_init();

	nimble_port_freertos_init(run_host_task);
}
