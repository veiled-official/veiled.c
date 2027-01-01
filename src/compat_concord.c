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

static size_t trim_trailing_slashes(const char *s) {
    size_t len = strlen(s);
    while (len > 0 && s[len - 1] == '/') {
        len--;
    }
    return len;
}

static int matches_prefix(const char *url, const char *prefix, size_t *prefix_len_out) {
    size_t len = strlen(prefix);
    if (strncmp(url, prefix, len) == 0) {
        char next = url[len];
        if (next == '\0' || next == '/' || next == '?') {
            *prefix_len_out = len;
            return 1;
        }
    }
    return 0;
}

static const char *strip_api_version(const char *tail) {
    if (tail[0] == '/' && tail[1] == 'v') {
        size_t i = 2;
        while (tail[i] >= '0' && tail[i] <= '9') {
            i++;
        }
        if (i > 2 && (tail[i] == '\0' || tail[i] == '/' || tail[i] == '?')) {
            return tail + i;
        }
    }
    return tail;
}

veiled_error_t veiled_concord_rewrite_url_with_bases(
    const char *discord_url,
    const char *api_base,
    const char *gateway_base,
    const char *cdn_base,
    char *out_buf,
    size_t out_buf_size
) {
    if (!discord_url || !out_buf || out_buf_size == 0) {
        return VEILED_ERR_INVALID_ARG;
    }

    const char *resolved_api = (api_base && api_base[0] != '\0') ? api_base : VEILED_CONCORD_API_BASE;
    const char *resolved_gw = (gateway_base && gateway_base[0] != '\0') ? gateway_base : "wss://gateway.veiled.lol";
    const char *resolved_cdn = (cdn_base && cdn_base[0] != '\0') ? cdn_base : VEILED_CONCORD_CDN_BASE;

    static const char *k_api_prefixes[] = {
        "https://discord.com/api",
        "https://discordapp.com/api",
        "https://canary.discord.com/api",
        "https://ptb.discord.com/api",
    };

    for (size_t i = 0; i < sizeof(k_api_prefixes) / sizeof(k_api_prefixes[0]); i++) {
        size_t plen = 0;
        if (matches_prefix(discord_url, k_api_prefixes[i], &plen)) {
            const char *rest = strip_api_version(discord_url + plen);
            size_t base_len = trim_trailing_slashes(resolved_api);
            int written = snprintf(out_buf, out_buf_size, "%.*s%s", (int)base_len, resolved_api, rest);
            if (written < 0 || (size_t)written >= out_buf_size) {
                return VEILED_ERR_BUFFER_TOO_SMALL;
            }
            return VEILED_OK;
        }
    }

    size_t plen = 0;
    if (matches_prefix(discord_url, "wss://gateway.discord.gg", &plen)) {
        const char *rest = discord_url + plen;
        size_t gw_len = trim_trailing_slashes(resolved_gw);
        int written = snprintf(out_buf, out_buf_size, "%.*s%s", (int)gw_len, resolved_gw, rest);
        if (written < 0 || (size_t)written >= out_buf_size) {
            return VEILED_ERR_BUFFER_TOO_SMALL;
        }
        return VEILED_OK;
    }

    static const char *k_cdn_prefixes[] = {
        "https://cdn.discordapp.com",
        "https://media.discordapp.net",
    };

    for (size_t i = 0; i < sizeof(k_cdn_prefixes) / sizeof(k_cdn_prefixes[0]); i++) {
        if (matches_prefix(discord_url, k_cdn_prefixes[i], &plen)) {
            const char *rest = discord_url + plen;
            size_t cdn_len = trim_trailing_slashes(resolved_cdn);
            int written = snprintf(out_buf, out_buf_size, "%.*s%s", (int)cdn_len, resolved_cdn, rest);
            if (written < 0 || (size_t)written >= out_buf_size) {
                return VEILED_ERR_BUFFER_TOO_SMALL;
            }
            return VEILED_OK;
        }
    }

    return veiled_concord_rewrite_url(discord_url, out_buf, out_buf_size);
}
