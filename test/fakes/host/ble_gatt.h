#ifndef FAKE_BLE_GATT_H
#define FAKE_BLE_GATT_H
#include <stdint.h>
#include "host/ble_uuid.h"
struct os_mbuf;
struct ble_gatt_access_ctxt { uint8_t op; struct os_mbuf *om; };
#define BLE_GATT_ACCESS_OP_READ_CHR  0
#define BLE_GATT_ACCESS_OP_WRITE_CHR 1
typedef int ble_gatt_access_fn(uint16_t, uint16_t, struct ble_gatt_access_ctxt *, void *);
struct ble_gatt_chr_def {
	const ble_uuid_t *uuid;
	ble_gatt_access_fn *access_cb;
	void *arg;
	void *descriptors;
	uint8_t flags;
	uint8_t min_key_size;
	uint16_t *val_handle;
};
struct ble_gatt_svc_def {
	uint8_t type;
	const ble_uuid_t *uuid;
	const struct ble_gatt_svc_def **includes;
	const struct ble_gatt_chr_def *characteristics;
};
#define BLE_GATT_SVC_TYPE_PRIMARY 1
#define BLE_GATT_CHR_F_READ     0x0002
#define BLE_GATT_CHR_F_WRITE    0x0008
#define BLE_GATT_CHR_F_NOTIFY   0x0010
#define BLE_GATT_CHR_F_INDICATE 0x0020
int ble_gatts_count_cfg(const struct ble_gatt_svc_def *defs);
int ble_gatts_add_svcs(const struct ble_gatt_svc_def *defs);
int ble_gatts_notify_custom(uint16_t conn, uint16_t handle, struct os_mbuf *om);
int ble_gatts_indicate_custom(uint16_t conn, uint16_t handle, struct os_mbuf *om);
#endif
