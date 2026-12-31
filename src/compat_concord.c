#include "veiled/compat_concord.h"

#include <stdio.h>
#include <string.h>

typedef struct veiled_url_mapping {
    const char *from;
    const char *to;
} veiled_url_mapping_t;

static const veiled_url_mapping_t k_mappings[] = {
    {"https://discord.com/api", "https://api.veiled.lol/api"},
    {"https://discordapp.com/api", "https://api.veiled.lol/api"},
    {"https://canary.discord.com/api", "https://api.veiled.lol/api"},
    {"https://ptb.discord.com/api", "https://api.veiled.lol/api"},
    {"https://discord.com", "https://api.veiled.lol"},
    {"https://discordapp.com", "https://api.veiled.lol"},
    {"https://canary.discord.com", "https://api.veiled.lol"},
    {"https://ptb.discord.com", "https://api.veiled.lol"},
    {"wss://gateway.discord.gg", "wss://gateway.veiled.lol"},
    {"https://cdn.discordapp.com", "https://cdn.veiled.lol"},
    {"https://media.discordapp.net", "https://cdn.veiled.lol"},
};

veiled_error_t veiled_concord_rewrite_url(
    const char *discord_url,
    char *out_buf,
    size_t out_buf_size
) {
    if (!discord_url || !out_buf || out_buf_size == 0) {
        return VEILED_ERR_INVALID_ARG;
    }

    size_t num_mappings = sizeof(k_mappings) / sizeof(k_mappings[0]);
    for (size_t i = 0; i < num_mappings; i++) {
        size_t from_len = strlen(k_mappings[i].from);
        if (strncmp(discord_url, k_mappings[i].from, from_len) == 0) {
            char next = discord_url[from_len];
            if (next == '\0' || next == '/' || next == '?') {
                const char *rest = discord_url + from_len;
                int written = snprintf(out_buf, out_buf_size, "%s%s", k_mappings[i].to, rest);
                if (written < 0 || (size_t)written >= out_buf_size) {
                    return VEILED_ERR_BUFFER_TOO_SMALL;
                }
                return VEILED_OK;
            }
        }
    }

    size_t url_len = strlen(discord_url);
    if (url_len >= out_buf_size) {
        return VEILED_ERR_BUFFER_TOO_SMALL;
    }
    memcpy(out_buf, discord_url, url_len + 1);
    return VEILED_OK;
}
