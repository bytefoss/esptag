#!/usr/bin/env bash
#
# Build the esptag firmware -> build_<target>/esptag.bin
#
#   ./build.sh                 build for the ESP32-C6
#   ./build.sh esp32           build for the classic ESP32
#   ./build.sh [target] flash  build, flash and open the serial log
#
# Fast Pair credentials come from ./secrets.env (copy secrets.env.example) or from FP_MODEL_ID and
# FP_ANTI_SPOOFING_KEY exported in your shell.
#
set -eo pipefail
cd "$(dirname "$0")"

# Target: ./build.sh [<esp32 target>] [flash]. Default is the ESP32-C6. Any BLE-capable ESP32 target
# works (esp32, esp32c3, esp32c6, esp32s3, esp32h2, esp32c2, ...); esp32 uses the legacy-advertiser
# path, the rest use extended advertising.
target=esp32c6
case "$1" in
  esp32*) target=$1; shift ;;
esac

[ -f secrets.env ] && source secrets.env
if [ -z "${FP_MODEL_ID:-}" ] || [ -z "${FP_ANTI_SPOOFING_KEY:-}" ]; then
  echo "Missing Fast Pair credentials."
  echo "  Copy secrets.env.example -> secrets.env and fill in FP_MODEL_ID + FP_ANTI_SPOOFING_KEY,"
  echo "  or export them in your shell."
  exit 1
fi
export FP_MODEL_ID
FP_ANTI_SPOOFING_KEY_HEX=$(printf %s "$FP_ANTI_SPOOFING_KEY" | base64 --decode | xxd -p -c 64)
export FP_ANTI_SPOOFING_KEY_HEX
if [ ${#FP_ANTI_SPOOFING_KEY_HEX} -ne 64 ]; then
  echo "FP_ANTI_SPOOFING_KEY must be the base64 of a 32-byte key."
  exit 1
fi

if ! command -v idf.py >/dev/null 2>&1; then
  source "${IDF_PATH:-$HOME/esp/esp-idf}/export.sh" >/dev/null
fi

# Optional local identity override (gitignored): copy sdkconfig.local.example to sdkconfig.local to
# make the tag report a specific manufacturer/model name and firmware version, instead of the generic
# defaults in main/Kconfig.projbuild. Delete build_<target>/sdkconfig after editing it, because
# defaults only apply to a fresh configuration.
sdkconfig_defaults="sdkconfig.defaults"
[ -f sdkconfig.local ] && sdkconfig_defaults="$sdkconfig_defaults;sdkconfig.local"

idf_args=(-B "build_$target" -DIDF_TARGET="$target" -DSDKCONFIG="build_$target/sdkconfig"
          -DSDKCONFIG_DEFAULTS="$sdkconfig_defaults")
idf.py "${idf_args[@]}" build
if [ "${1:-}" = flash ]; then
  idf.py "${idf_args[@]}" flash monitor
fi
