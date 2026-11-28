/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Find Hub Network (FHN, formerly FMDN) beacon: Beacon Actions characteristic, clock,
 * rotating ephemeral identifier and ringing. Written from the public specification at
 * developers.google.com/nearby/fast-pair/specifications/extensions/fmdn (v1.3).
 */
#ifndef FMDN_H_
#define FMDN_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "host/ble_gatt.h"

/* The ephemeral identifier changes every 2^10 = 1024 seconds. */
#define FMDN_ROTATION_PERIOD_S 1024

/* Value handle of the Beacon Actions characteristic, filled in when the GATT table registers. */
extern uint16_t fmdn_beacon_actions_handle;

/* Load the ephemeral identity key and the clock from NVS. Call before the host starts. */
void fmdn_init(void);

bool fmdn_is_provisioned(void);

/* False after a reboot until the phone reads the beacon parameters again. */
bool fmdn_is_clock_synced(void);

uint32_t fmdn_get_clock(void);
void fmdn_save_clock(void);

/* Recompute the ephemeral identifier for the current clock window. */
void fmdn_update_eid(void);

/* Build the Find Hub advertising frame around the current identifier. Returns its length. */
size_t fmdn_build_adv(uint8_t *adv);

int fmdn_access_beacon_actions(uint16_t conn_handle, uint16_t attr_handle,
			       struct ble_gatt_access_ctxt *ctxt, void *arg);

/* True once the connection proved knowledge of a key through a Beacon Actions request. */
bool fmdn_is_conn_authenticated(uint16_t conn_handle);

void fmdn_handle_disconnect(uint16_t conn_handle);

bool fmdn_is_ringing(void);
void fmdn_stop_ringing_by_button(void);

/* True while the tag is in unwanted tracking protection (separated) mode, so the owner's address
 * stays fixed for 24 h instead of rotating every ~17 minutes.
 */
bool fmdn_is_tracking_protection_active(void);

/* Call from the 50 ms UI tick: stops ringing once its timeout has elapsed. */
void fmdn_tick(void);

/* Abort at boot if the identifier maths does not reproduce an independently computed vector. */
void fmdn_check_eid(void);

#endif /* FMDN_H_ */
