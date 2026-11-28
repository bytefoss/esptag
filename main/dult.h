/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * DULT (Detecting Unwanted Location Trackers) Accessory Non-Owner Service. Find Hub requires a
 * provisioned locator tag to expose this service, so that any phone can identify the tag and make
 * it ring if it is travelling with someone who does not own it. Written from the IETF draft
 * draft-ietf-dult-accessory-protocol and Google's Find Hub DULT guidelines.
 */
#ifndef DULT_H_
#define DULT_H_

#include <stdbool.h>

/* Register the Accessory Non-Owner Service. Call before the host starts. */
void dult_init(void);

/* True while a DULT play-sound request is active, so the UI lights the same LED as ringing. */
bool dult_is_sounding(void);

/* Call from the 50 ms UI tick: stops a play-sound request once its duration has elapsed. */
void dult_tick(void);

/* Stop a play-sound request started over DULT, on a button press. */
void dult_stop_sound_by_button(void);

#endif /* DULT_H_ */
