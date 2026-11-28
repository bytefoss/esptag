# secp160r1 comes from micro-ecc (BSD-2-Clause), because Mbed TLS no longer has that curve. ESP-IDF
# already ships the micro-ecc source for its bootloader, so it is compiled from there instead of
# being copied into this repo.
set(micro_ecc_dir "$ENV{IDF_PATH}/components/bootloader/subproject/components/micro-ecc/micro-ecc")

idf_component_register(SRCS "secp160r1.c"
                       INCLUDE_DIRS "."
                       PRIV_INCLUDE_DIRS "${micro_ecc_dir}")
target_compile_options(${COMPONENT_LIB} PRIVATE -Wno-unused-function)

# NimBLE bundles tinycrypt, which reuses micro-ecc's function names with different signatures.
# Keeping only our own function visible stops the two from clashing at link time.
add_custom_command(TARGET ${COMPONENT_LIB} POST_BUILD
                   COMMAND ${CMAKE_OBJCOPY} --keep-global-symbol=secp160r1_multiply_base_point
                           $<TARGET_FILE:${COMPONENT_LIB}>)
