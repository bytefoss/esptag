#ifndef FAKE_BLE_UUID_H
#define FAKE_BLE_UUID_H
#include <stdint.h>
typedef struct { uint8_t type; } ble_uuid_t;
typedef struct { ble_uuid_t u; uint16_t value; } ble_uuid16_t;
typedef struct { ble_uuid_t u; uint8_t value[16]; } ble_uuid128_t;
#define BLE_UUID16_INIT(v)      { .u = { 0 }, .value = (v) }
#define BLE_UUID128_INIT(...)   { .u = { 0 }, .value = { __VA_ARGS__ } }
#endif
