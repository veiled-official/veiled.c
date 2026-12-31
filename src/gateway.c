#include "veiled/gateway.h"

#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

struct veiled_zlib_inflater {
    z_stream strm;
    bool initialized;
    uint8_t *in_buf;
    size_t in_len;
    size_t in_cap;
};

static char *gw_format_alloc(const char *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    va_list args_copy;
    va_copy(args_copy, args);
    int needed = vsnprintf(NULL, 0, fmt, args);
    va_end(args);
    if (needed < 0) {
        va_end(args_copy);
        return NULL;
    }
    char *buf = (char *)malloc((size_t)needed + 1);
    if (!buf) {
        va_end(args_copy);
        return NULL;
    }
    vsnprintf(buf, (size_t)needed + 1, fmt, args_copy);
    va_end(args_copy);
    return buf;
}

static char *gw_json_escape(const char *s) {
    if (!s) {
        return NULL;
    }
    size_t len = strlen(s);
    if (len > (SIZE_MAX - 1) / 6) {
        return NULL;
    }
    char *out = (char *)malloc(len * 6 + 1);
    if (!out) {
        return NULL;
    }
    size_t pos = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
            case '\"':
                out[pos++] = '\\';
                out[pos++] = '\"';
                break;
            case '\\':
                out[pos++] = '\\';
                out[pos++] = '\\';
                break;
            case '\b':
                out[pos++] = '\\';
                out[pos++] = 'b';
                break;
            case '\f':
                out[pos++] = '\\';
                out[pos++] = 'f';
                break;
            case '\n':
                out[pos++] = '\\';
                out[pos++] = 'n';
                break;
            case '\r':
                out[pos++] = '\\';
                out[pos++] = 'r';
                break;
            case '\t':
                out[pos++] = '\\';
                out[pos++] = 't';
                break;
            default:
                if (c < 0x20) {
                    int n = snprintf(out + pos, 7, "\\u%04x", (unsigned int)c);
                    if (n > 0) {
                        pos += (size_t)n;
                    }
                } else {
                    out[pos++] = (char)c;
                }
                break;
        }
    }
    out[pos] = '\0';
    return out;
}

veiled_zlib_inflater_t *veiled_zlib_inflater_create(void) {
    veiled_zlib_inflater_t *inf =
        (veiled_zlib_inflater_t *)calloc(1, sizeof(veiled_zlib_inflater_t));
    if (!inf) {
        return NULL;
    }
    if (inflateInit(&inf->strm) != Z_OK) {
        free(inf);
        return NULL;
    }
    inf->initialized = true;
    return inf;
}

veiled_error_t veiled_zlib_inflater_reset(veiled_zlib_inflater_t *inflater) {
    if (!inflater || !inflater->initialized) {
        return VEILED_ERR_INVALID_ARG;
    }
    inflater->in_len = 0;
    if (inflateReset(&inflater->strm) != Z_OK) {
        return VEILED_ERR_ZLIB;
    }
    return VEILED_OK;
}

void veiled_zlib_inflater_destroy(veiled_zlib_inflater_t *inflater) {
    if (!inflater) {
        return;
    }
    if (inflater->initialized) {
        inflateEnd(&inflater->strm);
        inflater->initialized = false;
    }
    free(inflater->in_buf);
    free(inflater);
}

veiled_error_t veiled_zlib_inflater_push(
    veiled_zlib_inflater_t *inflater,
    const uint8_t *chunk,
    size_t chunk_len,
    char **out_json,
    size_t *out_len
) {
    if (!inflater || !inflater->initialized || !out_json || !out_len) {
        return VEILED_ERR_INVALID_ARG;
    }
    *out_json = NULL;
    *out_len = 0;

    if (!chunk && chunk_len > 0) {
        return VEILED_ERR_INVALID_ARG;
    }
    if (chunk_len == 0) {
        return VEILED_OK;
    }

    if (inflater->in_len > SIZE_MAX - chunk_len) {
        return VEILED_ERR_NOMEM;
    }
    size_t needed = inflater->in_len + chunk_len;
    if (needed > inflater->in_cap) {
        size_t new_cap = inflater->in_cap == 0 ? 4096 : inflater->in_cap;
        while (new_cap < needed) {
            if (new_cap > SIZE_MAX / 2) {
                new_cap = needed;
                break;
            }
            new_cap *= 2;
        }
        uint8_t *grown = (uint8_t *)realloc(inflater->in_buf, new_cap);
        if (!grown) {
            return VEILED_ERR_NOMEM;
        }
        inflater->in_buf = grown;
        inflater->in_cap = new_cap;
    }
    memcpy(inflater->in_buf + inflater->in_len, chunk, chunk_len);
    inflater->in_len += chunk_len;

    if (inflater->in_len < 4) {
        return VEILED_OK;
    }
    const uint8_t *tail = inflater->in_buf + inflater->in_len - 4;
    if (!(tail[0] == 0x00 && tail[1] == 0x00 && tail[2] == 0xFF && tail[3] == 0xFF)) {
        return VEILED_OK;
    }

    if (inflater->in_len > (size_t)UINT32_MAX) {
        inflater->in_len = 0;
        return VEILED_ERR_ZLIB;
    }

    inflater->strm.next_in = inflater->in_buf;
    inflater->strm.avail_in = (uInt)inflater->in_len;

    size_t out_cap = inflater->in_len * 4;
    if (out_cap < 1024) {
        out_cap = 1024;
    }
    char *out = (char *)malloc(out_cap);
    if (!out) {
        inflater->in_len = 0;
        return VEILED_ERR_NOMEM;
    }
    size_t out_used = 0;

    for (;;) {
        if (out_cap - out_used <= 1) {
            if (out_cap > SIZE_MAX / 2) {
                free(out);
                inflater->in_len = 0;
                return VEILED_ERR_NOMEM;
            }
            size_t new_cap = out_cap * 2;
            char *grown = (char *)realloc(out, new_cap);
            if (!grown) {
                free(out);
                inflater->in_len = 0;
                return VEILED_ERR_NOMEM;
            }
            out = grown;
            out_cap = new_cap;
        }

        size_t avail_space = out_cap - out_used - 1;
        uInt chunk_out = avail_space > (size_t)UINT32_MAX ? UINT32_MAX : (uInt)avail_space;

        inflater->strm.next_out = (Bytef *)(out + out_used);
        inflater->strm.avail_out = chunk_out;

        int zret = inflate(&inflater->strm, Z_SYNC_FLUSH);
        size_t produced = (size_t)(chunk_out - inflater->strm.avail_out);
        out_used += produced;

        if (zret == Z_OK || zret == Z_STREAM_END) {
            if (inflater->strm.avail_in == 0 && inflater->strm.avail_out > 0) {
                break;
            }
            if (zret == Z_STREAM_END) {
                break;
            }
        } else if (zret == Z_BUF_ERROR && inflater->strm.avail_in == 0) {
            break;
        } else {
            free(out);
            inflater->in_len = 0;
            return VEILED_ERR_ZLIB;
        }
    }

    inflater->in_len = 0;
    out[out_used] = '\0';
    *out_json = out;
    *out_len = out_used;
    return VEILED_OK;
}

char *veiled_gateway_build_url(const char *base_ws_url, bool use_zlib_stream) {
    const char *base = (base_ws_url && base_ws_url[0] != '\0')
                           ? base_ws_url
                           : "wss://gateway.veiled.lol";
    size_t len = strlen(base);
    bool has_query = strchr(base, '?') != NULL;
    bool ends_with_slash = len > 0 && base[len - 1] == '/';

    const char *suffix = use_zlib_stream ? "v=10&encoding=json&compress=zlib-stream"
                                         : "v=10&encoding=json";

    if (has_query) {
        return gw_format_alloc("%s&%s", base, suffix);
    }
    if (ends_with_slash) {
        return gw_format_alloc("%s?%s", base, suffix);
    }
    return gw_format_alloc("%s/?%s", base, suffix);
}

char *veiled_gateway_build_identify(
    const char *token,
    uint64_t intents,
    const char *os,
    const char *browser,
    const char *device
) {
    if (!token || token[0] == '\0') {
        return NULL;
    }
    const char *os_str = (os && os[0] != '\0') ? os : "linux";
    const char *browser_str = (browser && browser[0] != '\0') ? browser : "veiled-c";
    const char *device_str = (device && device[0] != '\0') ? device : "veiled-c";

    char *esc_token = gw_json_escape(token);
    char *esc_os = gw_json_escape(os_str);
    char *esc_browser = gw_json_escape(browser_str);
    char *esc_device = gw_json_escape(device_str);
    if (!esc_token || !esc_os || !esc_browser || !esc_device) {
        free(esc_token);
        free(esc_os);
        free(esc_browser);
        free(esc_device);
        return NULL;
    }

    char *json = gw_format_alloc(
        "{\"op\":%d,\"d\":{\"token\":\"%s\",\"intents\":%" PRIu64
        ",\"properties\":{\"os\":\"%s\",\"browser\":\"%s\",\"device\":\"%s\"}}}",
        (int)VEILED_OP_IDENTIFY,
        esc_token,
        intents,
        esc_os,
        esc_browser,
        esc_device
    );

    free(esc_token);
    free(esc_os);
    free(esc_browser);
    free(esc_device);
    return json;
}

char *veiled_gateway_build_heartbeat(int64_t seq) {
    if (seq < 0) {
        return gw_format_alloc("{\"op\":%d,\"d\":null}", (int)VEILED_OP_HEARTBEAT);
    }
    return gw_format_alloc("{\"op\":%d,\"d\":%" PRId64 "}", (int)VEILED_OP_HEARTBEAT, seq);
}

char *veiled_gateway_build_resume(
    const char *token,
    const char *session_id,
    int64_t seq
) {
    if (!token || !session_id || seq < 0) {
        return NULL;
    }
    char *esc_token = gw_json_escape(token);
    char *esc_session = gw_json_escape(session_id);
    if (!esc_token || !esc_session) {
        free(esc_token);
        free(esc_session);
        return NULL;
    }

    char *json = gw_format_alloc(
        "{\"op\":%d,\"d\":{\"token\":\"%s\",\"session_id\":\"%s\",\"seq\":%" PRId64 "}}",
        (int)VEILED_OP_RESUME,
        esc_token,
        esc_session,
        seq
    );

    free(esc_token);
    free(esc_session);
    return json;
}

char *veiled_gateway_build_voice_state_update(
    const char *guild_id,
    const char *channel_id,
    bool self_mute,
    bool self_deaf
) {
    if (!guild_id || guild_id[0] == '\0') {
        return NULL;
    }
    char *esc_guild = gw_json_escape(guild_id);
    char *esc_channel = channel_id ? gw_json_escape(channel_id) : NULL;
    if (!esc_guild || (channel_id && !esc_channel)) {
        free(esc_guild);
        free(esc_channel);
        return NULL;
    }

    char *json = NULL;
    if (esc_channel) {
        json = gw_format_alloc(
            "{\"op\":%d,\"d\":{\"guild_id\":\"%s\",\"channel_id\":\"%s\","
            "\"self_mute\":%s,\"self_deaf\":%s}}",
            (int)VEILED_OP_VOICE_STATE_UPDATE,
            esc_guild,
            esc_channel,
            self_mute ? "true" : "false",
            self_deaf ? "true" : "false"
        );
    } else {
        json = gw_format_alloc(
            "{\"op\":%d,\"d\":{\"guild_id\":\"%s\",\"channel_id\":null,"
            "\"self_mute\":%s,\"self_deaf\":%s}}",
            (int)VEILED_OP_VOICE_STATE_UPDATE,
            esc_guild,
            self_mute ? "true" : "false",
            self_deaf ? "true" : "false"
        );
    }

    free(esc_guild);
    free(esc_channel);
    return json;
}
