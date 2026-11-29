/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Checks the secp160r1 base-point multiply used for the ephemeral identifier against a vector
 * computed independently (pure-Python curve arithmetic + OpenSSL AES), for EIK = 00..1F and
 * clock 0x12345678 with rotation exponent 10.
 */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "secp160r1.h"

int main(void)
{
	/* AES-256-ECB(EIK, clock block) from the reference script. */
	static const char *random_hex =
		"8dcd537ae5f9db2acae9e28df5fa0c5213d8e030e8d191e47db746f45dbf6e01";
	/* Expected EID x-coordinate (20 bytes). */
	static const uint8_t eid_expected[20] = {
		0xE2, 0x21, 0x35, 0x5B, 0x8B, 0xA1, 0xD8, 0xFE, 0xA8, 0xA2,
		0x04, 0x48, 0xCB, 0x05, 0x5E, 0x7D, 0xF6, 0x32, 0xE4, 0x9F};
	uint8_t number[32], scalar[20], eid[20];
	unsigned int byte;

	for (int i = 0; i < 32; i++) {
		sscanf(random_hex + 2 * i, "%2x", &byte);
		number[i] = byte;
	}
	assert(secp160r1_multiply_base_point(number, scalar, eid));
	if (memcmp(eid, eid_expected, sizeof(eid_expected)) != 0) {
		printf("FAIL: EID mismatch\n");
		return 1;
	}
	printf("PASS: secp160r1 EID matches the reference vector.\n");
	return 0;
}
