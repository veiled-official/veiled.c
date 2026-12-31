#include "veiled/ed25519.h"

#include <openssl/evp.h>
#include <stdlib.h>
#include <string.h>

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

static bool hex_decode_fixed(const char *hex, uint8_t *out, size_t expected_bytes) {
    if (!hex || !out) {
        return false;
    }
    if (strlen(hex) != expected_bytes * 2) {
        return false;
    }
    for (size_t i = 0; i < expected_bytes; i++) {
        int hi = hex_nibble(hex[i * 2]);
        int lo = hex_nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

bool veiled_verify_interaction_signature(
    const char *public_key_hex,
    const char *signature_hex,
    const char *timestamp,
    const uint8_t *body,
    size_t body_len
) {
    if (!public_key_hex || !signature_hex || !timestamp) {
        return false;
    }
    if (!body && body_len > 0) {
        return false;
    }

    uint8_t pubkey[32];
    uint8_t signature[64];
    if (!hex_decode_fixed(public_key_hex, pubkey, sizeof(pubkey))) {
        return false;
    }
    if (!hex_decode_fixed(signature_hex, signature, sizeof(signature))) {
        return false;
    }

    size_t ts_len = strlen(timestamp);
    if (ts_len > SIZE_MAX - body_len) {
        return false;
    }
    size_t msg_len = ts_len + body_len;
    uint8_t *msg = (uint8_t *)malloc(msg_len > 0 ? msg_len : 1);
    if (!msg) {
        return false;
    }
    if (ts_len > 0) {
        memcpy(msg, timestamp, ts_len);
    }
    if (body_len > 0) {
        memcpy(msg + ts_len, body, body_len);
    }

    bool valid = false;
    EVP_PKEY *pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, pubkey, sizeof(pubkey));
    if (pkey) {
        EVP_MD_CTX *ctx = EVP_MD_CTX_new();
        if (ctx) {
            if (EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, pkey) == 1) {
                if (EVP_DigestVerify(ctx, signature, sizeof(signature), msg, msg_len) == 1) {
                    valid = true;
                }
            }
            EVP_MD_CTX_free(ctx);
        }
        EVP_PKEY_free(pkey);
    }

    free(msg);
    return valid;
}
