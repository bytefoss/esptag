#ifndef FAKE_BLE_HS_H
#define FAKE_BLE_HS_H
#include <stdint.h>
#include <assert.h>
#include "host/ble_uuid.h"
#include "host/ble_gatt.h"
#include "host/ble_gap.h"
#define OS_MBUF_CAP 1024
struct os_mbuf { uint8_t data[OS_MBUF_CAP]; uint16_t len; };
#define BLE_HS_CONN_HANDLE_NONE 0xffff
#define BLE_ATT_ERR_INSUFFICIENT_AUTHOR     0x08
#define BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN  0x0d
#define BLE_ATT_ERR_UNLIKELY                0x0e
#define BLE_ATT_ERR_INSUFFICIENT_RES        0x11
int ble_hs_mbuf_to_flat(const struct os_mbuf *om, void *flat, uint16_t max_len, uint16_t *out_len);
struct os_mbuf *ble_hs_mbuf_from_flat(const void *buf, uint16_t len);
int os_mbuf_append(struct os_mbuf *om, const void *data, uint16_t len);
#endif
