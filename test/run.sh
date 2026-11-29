#!/usr/bin/env bash
# Host tests for the ESP32 build: fuzz the GATT parsers under AddressSanitizer, and check the
# secp160r1 ephemeral-identifier maths against a known vector. No hardware needed.
set -eo pipefail
cd "$(dirname "$0")"

MICRO_ECC="${IDF_PATH:-$HOME/esp/esp-idf}/components/bootloader/subproject/components/micro-ecc/micro-ecc"
SAN="-fsanitize=address,undefined -fno-sanitize-recover=all -g -O1"
INC="-Ifakes -I../main -I../components/secp160r1 -I$MICRO_ECC -include fakes/sdkconfig.h"

echo "== Building host fuzz (ASan + UBSan) =="
cc $SAN $INC -Wall host_fuzz.c ../main/fmdn.c dult_wrap.c fast_pair_wrap.c ../components/secp160r1/secp160r1.c -o /tmp/esptag_host_fuzz
echo "== Running GATT parser fuzz =="
/tmp/esptag_host_fuzz "${1:-300000}"

echo "== secp160r1 EID vector =="
cc $SAN -Wno-unused-function -I../components/secp160r1 -I"$MICRO_ECC" test_secp160r1.c \
   ../components/secp160r1/secp160r1.c -o /tmp/esptag_test_curve
/tmp/esptag_test_curve
