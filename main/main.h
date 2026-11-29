/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Tag-level state and actions owned by main.c. Everything here runs on the NimBLE host task.
 */
#ifndef MAIN_H_
#define MAIN_H_

#include <stdbool.h>
#include <stdint.h>

#include "nvs.h"

/* The one NVS namespace that holds the account key, the ephemeral identity key and the clock. */
extern nvs_handle_t tag_nvs;

bool tag_is_pairing_mode(void);

/* Start or stop the Find Hub and Fast Pair advertising sets to match the current tag state. */
void tag_update_advertising(void);

/* The phone stored its account key: leave pairing mode and start the 5-minute provisioning window. */
void tag_handle_account_key_written(void);

/* The phone set the ephemeral identity key: the tag is now a Find Hub beacon. */
void tag_handle_provisioned(void);

/* Wipe all keys and restart, after a delay that lets a pending GATT response reach the phone. */
void tag_schedule_factory_reset(uint32_t delay_ms);

/* Unwanted tracking protection mode was turned on or off over GATT: refresh advertising and fix or
 * release the BLE address.
 */
void tag_handle_tracking_protection_changed(void);

#endif /* MAIN_H_ */
