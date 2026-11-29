/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Compiles the real dult.c and exposes its static write handler so the host fuzz can drive it.
 * The platform stubs it depends on come from host_fuzz.c at link time.
 */
#include "host/ble_hs.h"
#include "dult.c"

int test_access_anos(uint16_t conn, uint16_t handle, struct ble_gatt_access_ctxt *ctxt, void *arg)
{
	return access_anos(conn, handle, ctxt, arg);
}
