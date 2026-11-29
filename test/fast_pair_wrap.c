/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Compiles the real fast_pair.c and exposes its static write handlers so the host fuzz can drive
 * them. Platform stubs come from host_fuzz.c at link time.
 */
#include "host/ble_hs.h"
#include "fast_pair.c"

int test_access_key_based_pairing(uint16_t c, uint16_t h, struct ble_gatt_access_ctxt *x, void *a)
{
	return access_key_based_pairing(c, h, x, a);
}
int test_access_account_key(uint16_t c, uint16_t h, struct ble_gatt_access_ctxt *x, void *a)
{
	return access_account_key(c, h, x, a);
}
int test_access_passkey(uint16_t c, uint16_t h, struct ble_gatt_access_ctxt *x, void *a)
{
	return access_passkey(c, h, x, a);
}
