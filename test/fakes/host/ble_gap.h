#ifndef FAKE_BLE_GAP_H
#define FAKE_BLE_GAP_H
#include <stdint.h>
struct ble_gap_addr { uint8_t type; uint8_t val[6]; };
struct ble_gap_conn_desc { struct ble_gap_addr our_ota_addr; uint16_t conn_handle; };
int ble_gap_conn_find(uint16_t handle, struct ble_gap_conn_desc *out);
#endif
