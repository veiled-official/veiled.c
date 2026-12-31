#ifndef VEILED_ED25519_H
#define VEILED_ED25519_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

bool veiled_verify_interaction_signature(
    const char *public_key_hex,
    const char *signature_hex,
    const char *timestamp,
    const uint8_t *body,
    size_t body_len
);

#ifdef __cplusplus
}
#endif

#endif
