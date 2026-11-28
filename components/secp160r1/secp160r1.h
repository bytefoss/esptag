/*
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef SECP160R1_H_
#define SECP160R1_H_

#include <stdint.h>

#define SECP160R1_COORDINATE_LEN 20

/* Reduce a 256-bit big-endian number modulo the curve order n to get the scalar r, and multiply
 * the base point by it. Returns the low 160 bits of r and the x coordinate of r * G, both
 * big-endian. Returns 0 only if r is zero.
 */
int secp160r1_multiply_base_point(const uint8_t *number, uint8_t *scalar, uint8_t *point_x);

#endif /* SECP160R1_H_ */
