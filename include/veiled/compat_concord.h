#ifndef VEILED_COMPAT_CONCORD_H
#define VEILED_COMPAT_CONCORD_H

#include "veiled/veiled.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define VEILED_CONCORD_API_BASE "https://api.veiled.lol/api/v10"
#define VEILED_CONCORD_GATEWAY_URL "wss://gateway.veiled.lol/?v=10&encoding=json&compress=zlib-stream"
#define VEILED_CONCORD_CDN_BASE "https://cdn.veiled.lol"

veiled_error_t veiled_concord_rewrite_url(
    const char *discord_url,
    char *out_buf,
    size_t out_buf_size
);

veiled_error_t veiled_concord_rewrite_url_with_bases(
    const char *discord_url,
    const char *api_base,
    const char *gateway_base,
    const char *cdn_base,
    char *out_buf,
    size_t out_buf_size
);

#ifdef __cplusplus
}
#endif

#endif
