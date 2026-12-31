#ifndef VEILED_GATEWAY_H
#define VEILED_GATEWAY_H

#include "veiled/veiled.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum veiled_gateway_opcode {
    VEILED_OP_DISPATCH = 0,
    VEILED_OP_HEARTBEAT = 1,
    VEILED_OP_IDENTIFY = 2,
    VEILED_OP_PRESENCE_UPDATE = 3,
    VEILED_OP_VOICE_STATE_UPDATE = 4,
    VEILED_OP_RESUME = 6,
    VEILED_OP_RECONNECT = 7,
    VEILED_OP_REQUEST_GUILD_MEMBERS = 8,
    VEILED_OP_INVALID_SESSION = 9,
    VEILED_OP_HELLO = 10,
    VEILED_OP_HEARTBEAT_ACK = 11
} veiled_gateway_opcode_t;

typedef struct veiled_zlib_inflater veiled_zlib_inflater_t;

veiled_zlib_inflater_t *veiled_zlib_inflater_create(void);
veiled_error_t veiled_zlib_inflater_reset(veiled_zlib_inflater_t *inflater);
void veiled_zlib_inflater_destroy(veiled_zlib_inflater_t *inflater);

veiled_error_t veiled_zlib_inflater_push(
    veiled_zlib_inflater_t *inflater,
    const uint8_t *chunk,
    size_t chunk_len,
    char **out_json,
    size_t *out_len
);

char *veiled_gateway_build_url(const char *base_ws_url, bool use_zlib_stream);

char *veiled_gateway_build_identify(
    const char *token,
    uint64_t intents,
    const char *os,
    const char *browser,
    const char *device
);

char *veiled_gateway_build_heartbeat(int64_t seq);

char *veiled_gateway_build_resume(
    const char *token,
    const char *session_id,
    int64_t seq
);

char *veiled_gateway_build_voice_state_update(
    const char *guild_id,
    const char *channel_id,
    bool self_mute,
    bool self_deaf
);

#ifdef __cplusplus
}
#endif

#endif
