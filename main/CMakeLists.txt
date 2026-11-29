if(NOT DEFINED ENV{FP_MODEL_ID} OR NOT DEFINED ENV{FP_ANTI_SPOOFING_KEY_HEX})
  message(FATAL_ERROR "Fast Pair credentials are not set: build with ./build.sh, which reads secrets.env")
endif()

idf_component_register(SRCS "main.c" "fast_pair.c" "fmdn.c" "dult.c"
                       INCLUDE_DIRS "."
                       REQUIRES bt nvs_flash mbedtls esp_driver_gpio esp_timer secp160r1)

target_compile_definitions(${COMPONENT_LIB} PRIVATE
  FP_MODEL_ID=$ENV{FP_MODEL_ID}
  FP_ANTI_SPOOFING_KEY_HEX="$ENV{FP_ANTI_SPOOFING_KEY_HEX}")
