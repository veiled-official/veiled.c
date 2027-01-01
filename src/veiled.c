#define _POSIX_C_SOURCE 200809L

#include "veiled/veiled.h"

#include <ctype.h>
#include <curl/curl.h>
#include <inttypes.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <time.h>
#endif

struct veiled_client {
    char *token;
    char *base_url;
    char *user_agent;
    char *auth_prefix;
    long timeout_ms;
    int max_retries;
};

typedef struct veiled_buf {
    char *data;
    size_t len;
    size_t cap;
    bool oom;
} veiled_buf_t;

typedef struct veiled_header_ctx {
    double retry_after_sec;
    bool has_retry_after;
} veiled_header_ctx_t;

static char *veiled_strdup_internal(const char *s) {
    if (!s) {
        return NULL;
    }
    size_t len = strlen(s);
    char *copy = (char *)malloc(len + 1);
    if (!copy) {
        return NULL;
    }
    memcpy(copy, s, len + 1);
    return copy;
}

static char *veiled_strip_trailing_slash(const char *s) {
    if (!s) {
        return NULL;
    }
    size_t len = strlen(s);
    while (len > 0 && s[len - 1] == '/') {
        len--;
    }
    char *copy = (char *)malloc(len + 1);
    if (!copy) {
        return NULL;
    }
    memcpy(copy, s, len);
    copy[len] = '\0';
    return copy;
}

static void veiled_sleep_seconds(double seconds) {
    if (seconds <= 0.0 || !isfinite(seconds)) {
        return;
    }
    if (seconds > 300.0) {
        seconds = 300.0;
    }
#ifdef _WIN32
    DWORD ms = (DWORD)(seconds * 1000.0);
    if (ms == 0) {
        ms = 1;
    }
    Sleep(ms);
#else
    struct timespec ts;
    ts.tv_sec = (time_t)seconds;
    double frac = seconds - (double)ts.tv_sec;
    ts.tv_nsec = (long)(frac * 1000000000.0);
    if (ts.tv_nsec < 0) {
        ts.tv_nsec = 0;
    } else if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec += 1;
        ts.tv_nsec -= 1000000000L;
    }
    nanosleep(&ts, NULL);
#endif
}

static int veiled_strncasecmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];
        int diff = tolower(ca) - tolower(cb);
        if (diff != 0 || ca == '\0' || cb == '\0') {
            return diff;
        }
    }
    return 0;
}

static char *veiled_percent_encode(const char *input) {
    if (!input) {
        return NULL;
    }
    size_t len = strlen(input);
    if (len > (SIZE_MAX - 1) / 3) {
        return NULL;
    }
    char *out = (char *)malloc(len * 3 + 1);
    if (!out) {
        return NULL;
    }
    static const char hex[] = "0123456789ABCDEF";
    size_t pos = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)input[i];
        if ((c >= 'A' && c <= 'Z') ||
            (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') ||
            c == '-' || c == '_' || c == '.' || c == '~') {
            out[pos++] = (char)c;
        } else {
            out[pos++] = '%';
            out[pos++] = hex[(c >> 4) & 0x0F];
            out[pos++] = hex[c & 0x0F];
        }
    }
    out[pos] = '\0';
    return out;
}

static char *veiled_json_escape_string(const char *s) {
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

static size_t veiled_write_cb(void *ptr, size_t size, size_t nmemb, void *userdata) {
    veiled_buf_t *buf = (veiled_buf_t *)userdata;
    if (buf->oom) {
        return 0;
    }
    if (nmemb != 0 && size > SIZE_MAX / nmemb) {
        buf->oom = true;
        return 0;
    }
    size_t total = size * nmemb;
    if (total == 0) {
        return 0;
    }
    if (buf->len > SIZE_MAX - total - 1) {
        buf->oom = true;
        return 0;
    }
    size_t needed = buf->len + total + 1;
    if (needed > buf->cap) {
        size_t new_cap = buf->cap == 0 ? 512 : buf->cap;
        while (new_cap < needed) {
            if (new_cap > SIZE_MAX / 2) {
                new_cap = needed;
                break;
            }
            new_cap *= 2;
        }
        char *grown = (char *)realloc(buf->data, new_cap);
        if (!grown) {
            buf->oom = true;
            return 0;
        }
        buf->data = grown;
        buf->cap = new_cap;
    }
    memcpy(buf->data + buf->len, ptr, total);
    buf->len += total;
    buf->data[buf->len] = '\0';
    return total;
}

static size_t veiled_header_cb(char *buffer, size_t size, size_t nitems, void *userdata) {
    veiled_header_ctx_t *ctx = (veiled_header_ctx_t *)userdata;
    size_t total = size * nitems;
    const char *prefix = "retry-after:";
    size_t prefix_len = strlen(prefix);
    if (total >= prefix_len && veiled_strncasecmp(buffer, prefix, prefix_len) == 0) {
        size_t val_len = total - prefix_len;
        char tmp[64];
        size_t copy_len = val_len < sizeof(tmp) - 1 ? val_len : sizeof(tmp) - 1;
        memcpy(tmp, buffer + prefix_len, copy_len);
        tmp[copy_len] = '\0';
        char *p = tmp;
        while (*p && isspace((unsigned char)*p)) {
            p++;
        }
        char *endptr = NULL;
        double val = strtod(p, &endptr);
        if (endptr != p && isfinite(val) && val >= 0.0) {
            ctx->retry_after_sec = val;
            ctx->has_retry_after = true;
        }
    }
    return total;
}

static bool veiled_parse_json_retry_after(const char *body, double *out_sec) {
    if (!body || !out_sec) {
        return false;
    }
    const char *key = "\"retry_after\"";
    const char *pos = strstr(body, key);
    if (!pos) {
        return false;
    }
    pos += strlen(key);
    while (*pos && (isspace((unsigned char)*pos) || *pos == ':')) {
        pos++;
    }
    char *endptr = NULL;
    double val = strtod(pos, &endptr);
    if (endptr != pos && isfinite(val) && val >= 0.0) {
        *out_sec = val;
        return true;
    }
    return false;
}

veiled_error_t veiled_global_init(void) {
    CURLcode rc = curl_global_init(CURL_GLOBAL_DEFAULT);
    return rc == CURLE_OK ? VEILED_OK : VEILED_ERR_NETWORK;
}

void veiled_global_cleanup(void) {
    curl_global_cleanup();
}

void veiled_free(void *ptr) {
    free(ptr);
}

const char *veiled_strerror(veiled_error_t err) {
    switch (err) {
        case VEILED_OK:
            return "OK";
        case VEILED_ERR_INVALID_ARG:
            return "Invalid argument";
        case VEILED_ERR_NOMEM:
            return "Out of memory";
        case VEILED_ERR_NETWORK:
            return "Network / transport error";
        case VEILED_ERR_HTTP:
            return "HTTP error status";
        case VEILED_ERR_RATE_LIMITED:
            return "Rate limited (HTTP 429 retries exhausted)";
        case VEILED_ERR_ZLIB:
            return "zlib decompression error";
        case VEILED_ERR_CRYPTO:
            return "Cryptographic error";
        case VEILED_ERR_BUFFER_TOO_SMALL:
            return "Output buffer too small";
        case VEILED_ERR_UNSUPPORTED:
            return "Unsupported protocol or operation";
        default:
            return "Unknown error";
    }
}

veiled_client_t *veiled_client_create(const veiled_client_config_t *config) {
    if (!config || !config->token || config->token[0] == '\0') {
        return NULL;
    }
    veiled_client_t *client = (veiled_client_t *)calloc(1, sizeof(veiled_client_t));
    if (!client) {
        return NULL;
    }

    const char *base_url = (config->base_url && config->base_url[0] != '\0')
                               ? config->base_url
                               : VEILED_DEFAULT_API_BASE;
    const char *user_agent = (config->user_agent && config->user_agent[0] != '\0')
                                 ? config->user_agent
                                 : "veiled-c/" VEILED_VERSION_STRING " (+https://veiled.lol)";
    const char *auth_prefix = (config->auth_prefix && config->auth_prefix[0] != '\0')
                                  ? config->auth_prefix
                                  : "Bot";

    client->token = veiled_strdup_internal(config->token);
    client->base_url = veiled_strip_trailing_slash(base_url);
    client->user_agent = veiled_strdup_internal(user_agent);
    client->auth_prefix = veiled_strdup_internal(auth_prefix);
    client->timeout_ms = config->timeout_ms > 0 ? config->timeout_ms : 30000L;
    if (config->max_retries == 0) {
        client->max_retries = 5;
    } else if (config->max_retries < 0) {
        client->max_retries = 0;
    } else {
        client->max_retries = config->max_retries;
    }

    if (!client->token || !client->base_url || !client->user_agent || !client->auth_prefix) {
        veiled_client_destroy(client);
        return NULL;
    }
    return client;
}

void veiled_client_destroy(veiled_client_t *client) {
    if (!client) {
        return;
    }
    free(client->token);
    free(client->base_url);
    free(client->user_agent);
    free(client->auth_prefix);
    free(client);
}

void veiled_response_free(veiled_response_t *resp) {
    if (!resp) {
        return;
    }
    free(resp->body);
    resp->body = NULL;
    resp->body_len = 0;
    resp->status_code = 0;
    resp->retry_after_sec = 0.0;
    resp->error = VEILED_OK;
}

static char *veiled_format_alloc(const char *fmt, ...) {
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

veiled_error_t veiled_rest_request(
    veiled_client_t *client,
    const char *method,
    const char *path,
    const char *json_body,
    const char *audit_log_reason,
    veiled_response_t *out_resp
) {
    if (!client || !method || !path || !out_resp) {
        return VEILED_ERR_INVALID_ARG;
    }
    memset(out_resp, 0, sizeof(*out_resp));

    char *full_url = NULL;
    if (path[0] == '/') {
        full_url = veiled_format_alloc("%s%s", client->base_url, path);
    } else {
        full_url = veiled_format_alloc("%s/%s", client->base_url, path);
    }
    if (!full_url) {
        out_resp->error = VEILED_ERR_NOMEM;
        return VEILED_ERR_NOMEM;
    }

    char *auth_header = veiled_format_alloc("Authorization: %s %s", client->auth_prefix, client->token);
    if (!auth_header) {
        free(full_url);
        out_resp->error = VEILED_ERR_NOMEM;
        return VEILED_ERR_NOMEM;
    }

    char *reason_header = NULL;
    if (audit_log_reason && audit_log_reason[0] != '\0') {
        char *encoded = veiled_percent_encode(audit_log_reason);
        if (!encoded) {
            free(auth_header);
            free(full_url);
            out_resp->error = VEILED_ERR_NOMEM;
            return VEILED_ERR_NOMEM;
        }
        reason_header = veiled_format_alloc("X-Audit-Log-Reason: %s", encoded);
        free(encoded);
        if (!reason_header) {
            free(auth_header);
            free(full_url);
            out_resp->error = VEILED_ERR_NOMEM;
            return VEILED_ERR_NOMEM;
        }
    }

    int attempt = 0;
    veiled_error_t final_err = VEILED_OK;

    for (;;) {
        CURL *curl = curl_easy_init();
        if (!curl) {
            final_err = VEILED_ERR_NETWORK;
            break;
        }

        veiled_buf_t body_buf = {0};
        veiled_header_ctx_t hdr_ctx = {0};
        struct curl_slist *headers = NULL;

        headers = curl_slist_append(headers, auth_header);
        headers = curl_slist_append(headers, "Accept: application/json");
        if (json_body != NULL) {
            headers = curl_slist_append(headers, "Content-Type: application/json");
        }
        if (reason_header != NULL) {
            headers = curl_slist_append(headers, reason_header);
        }

        curl_easy_setopt(curl, CURLOPT_URL, full_url);
        curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, method);
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
        curl_easy_setopt(curl, CURLOPT_USERAGENT, client->user_agent);
        curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, client->timeout_ms);
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, veiled_write_cb);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &body_buf);
        curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, veiled_header_cb);
        curl_easy_setopt(curl, CURLOPT_HEADERDATA, &hdr_ctx);
        curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);

        if (json_body != NULL) {
            curl_easy_setopt(curl, CURLOPT_POSTFIELDS, json_body);
            curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long)strlen(json_body));
        } else if (strcmp(method, "POST") == 0 || strcmp(method, "PUT") == 0 ||
                   strcmp(method, "PATCH") == 0) {
            curl_easy_setopt(curl, CURLOPT_POSTFIELDS, "");
            curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, 0L);
        }

        CURLcode rc = curl_easy_perform(curl);
        long http_code = 0;
        if (rc == CURLE_OK) {
            curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
        }

        curl_slist_free_all(headers);
        curl_easy_cleanup(curl);

        if (body_buf.oom) {
            free(body_buf.data);
            final_err = VEILED_ERR_NOMEM;
            break;
        }
        if (rc != CURLE_OK) {
            free(body_buf.data);
            final_err = VEILED_ERR_NETWORK;
            break;
        }

        double retry_after = 0.0;
        if (http_code == 429L) {
            if (hdr_ctx.has_retry_after) {
                retry_after = hdr_ctx.retry_after_sec;
            } else if (body_buf.data && veiled_parse_json_retry_after(body_buf.data, &retry_after)) {

            } else {
                retry_after = 1.0;
            }

            if (attempt < client->max_retries) {
                free(body_buf.data);
                veiled_sleep_seconds(retry_after);
                attempt++;
                continue;
            }
        }

        out_resp->status_code = http_code;
        out_resp->body = body_buf.data;
        out_resp->body_len = body_buf.len;
        out_resp->retry_after_sec = retry_after;

        if (http_code >= 200L && http_code < 300L) {
            final_err = VEILED_OK;
        } else if (http_code == 429L) {
            final_err = VEILED_ERR_RATE_LIMITED;
        } else {
            final_err = VEILED_ERR_HTTP;
        }
        break;
    }

    free(reason_header);
    free(auth_header);
    free(full_url);

    out_resp->error = final_err;
    return final_err;
}

static veiled_error_t veiled_req_fmt(
    veiled_client_t *client,
    const char *method,
    const char *json_body,
    const char *audit_log_reason,
    veiled_response_t *out_resp,
    const char *path_fmt,
    ...
) {
    va_list args;
    va_start(args, path_fmt);
    va_list args_copy;
    va_copy(args_copy, args);
    int needed = vsnprintf(NULL, 0, path_fmt, args);
    va_end(args);
    if (needed < 0) {
        va_end(args_copy);
        return VEILED_ERR_INVALID_ARG;
    }
    char *path = (char *)malloc((size_t)needed + 1);
    if (!path) {
        va_end(args_copy);
        return VEILED_ERR_NOMEM;
    }
    vsnprintf(path, (size_t)needed + 1, path_fmt, args_copy);
    va_end(args_copy);

    veiled_error_t err =
        veiled_rest_request(client, method, path, json_body, audit_log_reason, out_resp);
    free(path);
    return err;
}

veiled_error_t veiled_get_gateway_bot(veiled_client_t *client, veiled_response_t *out_resp) {
    return veiled_rest_request(client, "GET", "/gateway/bot", NULL, NULL, out_resp);
}

veiled_error_t veiled_get_current_user(veiled_client_t *client, veiled_response_t *out_resp) {
    return veiled_rest_request(client, "GET", "/users/@me", NULL, NULL, out_resp);
}

veiled_error_t veiled_modify_current_user(
    veiled_client_t *client,
    const char *json_body,
    veiled_response_t *out_resp
) {
    return veiled_rest_request(client, "PATCH", "/users/@me", json_body, NULL, out_resp);
}

veiled_error_t veiled_get_user(
    veiled_client_t *client,
    const char *user_id,
    veiled_response_t *out_resp
) {
    if (!user_id) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(client, "GET", NULL, NULL, out_resp, "/users/%s", user_id);
}

veiled_error_t veiled_get_current_user_guilds(veiled_client_t *client, veiled_response_t *out_resp) {
    return veiled_rest_request(client, "GET", "/users/@me/guilds", NULL, NULL, out_resp);
}

veiled_error_t veiled_get_guild(
    veiled_client_t *client,
    const char *guild_id,
    veiled_response_t *out_resp
) {
    if (!guild_id) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(client, "GET", NULL, NULL, out_resp, "/guilds/%s", guild_id);
}

veiled_error_t veiled_modify_guild(
    veiled_client_t *client,
    const char *guild_id,
    const char *json_body,
    const char *audit_log_reason,
    veiled_response_t *out_resp
) {
    if (!guild_id) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(client, "PATCH", json_body, audit_log_reason, out_resp, "/guilds/%s", guild_id);
}

veiled_error_t veiled_get_guild_channels(
    veiled_client_t *client,
    const char *guild_id,
    veiled_response_t *out_resp
) {
    if (!guild_id) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(client, "GET", NULL, NULL, out_resp, "/guilds/%s/channels", guild_id);
}

veiled_error_t veiled_create_guild_channel(
    veiled_client_t *client,
    const char *guild_id,
    const char *json_body,
    const char *audit_log_reason,
    veiled_response_t *out_resp
) {
    if (!guild_id) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client, "POST", json_body, audit_log_reason, out_resp, "/guilds/%s/channels", guild_id
    );
}

veiled_error_t veiled_get_channel(
    veiled_client_t *client,
    const char *channel_id,
    veiled_response_t *out_resp
) {
    if (!channel_id) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(client, "GET", NULL, NULL, out_resp, "/channels/%s", channel_id);
}

veiled_error_t veiled_modify_channel(
    veiled_client_t *client,
    const char *channel_id,
    const char *json_body,
    const char *audit_log_reason,
    veiled_response_t *out_resp
) {
    if (!channel_id) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client, "PATCH", json_body, audit_log_reason, out_resp, "/channels/%s", channel_id
    );
}

veiled_error_t veiled_delete_channel(
    veiled_client_t *client,
    const char *channel_id,
    const char *audit_log_reason,
    veiled_response_t *out_resp
) {
    if (!channel_id) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client, "DELETE", NULL, audit_log_reason, out_resp, "/channels/%s", channel_id
    );
}

veiled_error_t veiled_get_channel_messages(
    veiled_client_t *client,
    const char *channel_id,
    int limit,
    veiled_response_t *out_resp
) {
    if (!channel_id) {
        return VEILED_ERR_INVALID_ARG;
    }
    if (limit > 0) {
        return veiled_req_fmt(
            client, "GET", NULL, NULL, out_resp, "/channels/%s/messages?limit=%d", channel_id, limit
        );
    }
    return veiled_req_fmt(client, "GET", NULL, NULL, out_resp, "/channels/%s/messages", channel_id);
}

veiled_error_t veiled_get_channel_message(
    veiled_client_t *client,
    const char *channel_id,
    const char *message_id,
    veiled_response_t *out_resp
) {
    if (!channel_id || !message_id) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client, "GET", NULL, NULL, out_resp, "/channels/%s/messages/%s", channel_id, message_id
    );
}

veiled_error_t veiled_create_message(
    veiled_client_t *client,
    const char *channel_id,
    const char *json_body,
    veiled_response_t *out_resp
) {
    if (!channel_id || !json_body) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client, "POST", json_body, NULL, out_resp, "/channels/%s/messages", channel_id
    );
}

veiled_error_t veiled_edit_message(
    veiled_client_t *client,
    const char *channel_id,
    const char *message_id,
    const char *json_body,
    veiled_response_t *out_resp
) {
    if (!channel_id || !message_id || !json_body) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client,
        "PATCH",
        json_body,
        NULL,
        out_resp,
        "/channels/%s/messages/%s",
        channel_id,
        message_id
    );
}

veiled_error_t veiled_delete_message(
    veiled_client_t *client,
    const char *channel_id,
    const char *message_id,
    const char *audit_log_reason,
    veiled_response_t *out_resp
) {
    if (!channel_id || !message_id) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client,
        "DELETE",
        NULL,
        audit_log_reason,
        out_resp,
        "/channels/%s/messages/%s",
        channel_id,
        message_id
    );
}

veiled_error_t veiled_get_poll_answer_voters(
    veiled_client_t *client,
    const char *channel_id,
    const char *message_id,
    int answer_id,
    veiled_response_t *out_resp
) {
    if (!channel_id || !message_id || answer_id <= 0) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client,
        "GET",
        NULL,
        NULL,
        out_resp,
        "/channels/%s/polls/%s/answers/%d",
        channel_id,
        message_id,
        answer_id
    );
}

veiled_error_t veiled_expire_poll(
    veiled_client_t *client,
    const char *channel_id,
    const char *message_id,
    veiled_response_t *out_resp
) {
    if (!channel_id || !message_id) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client,
        "POST",
        NULL,
        NULL,
        out_resp,
        "/channels/%s/polls/%s/expire",
        channel_id,
        message_id
    );
}

veiled_error_t veiled_get_global_commands(
    veiled_client_t *client,
    const char *application_id,
    veiled_response_t *out_resp
) {
    if (!application_id) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client, "GET", NULL, NULL, out_resp, "/applications/%s/commands", application_id
    );
}

veiled_error_t veiled_create_global_command(
    veiled_client_t *client,
    const char *application_id,
    const char *json_body,
    veiled_response_t *out_resp
) {
    if (!application_id || !json_body) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client, "POST", json_body, NULL, out_resp, "/applications/%s/commands", application_id
    );
}

veiled_error_t veiled_edit_global_command(
    veiled_client_t *client,
    const char *application_id,
    const char *command_id,
    const char *json_body,
    veiled_response_t *out_resp
) {
    if (!application_id || !command_id || !json_body) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client,
        "PATCH",
        json_body,
        NULL,
        out_resp,
        "/applications/%s/commands/%s",
        application_id,
        command_id
    );
}

veiled_error_t veiled_delete_global_command(
    veiled_client_t *client,
    const char *application_id,
    const char *command_id,
    veiled_response_t *out_resp
) {
    if (!application_id || !command_id) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client,
        "DELETE",
        NULL,
        NULL,
        out_resp,
        "/applications/%s/commands/%s",
        application_id,
        command_id
    );
}

veiled_error_t veiled_get_guild_commands(
    veiled_client_t *client,
    const char *application_id,
    const char *guild_id,
    veiled_response_t *out_resp
) {
    if (!application_id || !guild_id) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client,
        "GET",
        NULL,
        NULL,
        out_resp,
        "/applications/%s/guilds/%s/commands",
        application_id,
        guild_id
    );
}

veiled_error_t veiled_create_guild_command(
    veiled_client_t *client,
    const char *application_id,
    const char *guild_id,
    const char *json_body,
    veiled_response_t *out_resp
) {
    if (!application_id || !guild_id || !json_body) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client,
        "POST",
        json_body,
        NULL,
        out_resp,
        "/applications/%s/guilds/%s/commands",
        application_id,
        guild_id
    );
}

veiled_error_t veiled_get_guild_command_permissions(
    veiled_client_t *client,
    const char *application_id,
    const char *guild_id,
    veiled_response_t *out_resp
) {
    if (!application_id || !guild_id) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client,
        "GET",
        NULL,
        NULL,
        out_resp,
        "/applications/%s/guilds/%s/commands/permissions",
        application_id,
        guild_id
    );
}

veiled_error_t veiled_get_command_permissions(
    veiled_client_t *client,
    const char *application_id,
    const char *guild_id,
    const char *command_id,
    veiled_response_t *out_resp
) {
    if (!application_id || !guild_id || !command_id) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client,
        "GET",
        NULL,
        NULL,
        out_resp,
        "/applications/%s/guilds/%s/commands/%s/permissions",
        application_id,
        guild_id,
        command_id
    );
}

veiled_error_t veiled_edit_command_permissions(
    veiled_client_t *client,
    const char *application_id,
    const char *guild_id,
    const char *command_id,
    const char *json_body,
    veiled_response_t *out_resp
) {
    if (!application_id || !guild_id || !command_id || !json_body) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client,
        "PUT",
        json_body,
        NULL,
        out_resp,
        "/applications/%s/guilds/%s/commands/%s/permissions",
        application_id,
        guild_id,
        command_id
    );
}

veiled_error_t veiled_get_guild_member(
    veiled_client_t *client,
    const char *guild_id,
    const char *user_id,
    veiled_response_t *out_resp
) {
    if (!guild_id || !user_id) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client, "GET", NULL, NULL, out_resp, "/guilds/%s/members/%s", guild_id, user_id
    );
}

veiled_error_t veiled_add_guild_member(
    veiled_client_t *client,
    const char *guild_id,
    const char *user_id,
    const char *json_body,
    veiled_response_t *out_resp
) {
    if (!guild_id || !user_id || !json_body) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client, "PUT", json_body, NULL, out_resp, "/guilds/%s/members/%s", guild_id, user_id
    );
}

veiled_error_t veiled_modify_guild_member(
    veiled_client_t *client,
    const char *guild_id,
    const char *user_id,
    const char *json_body,
    const char *audit_log_reason,
    veiled_response_t *out_resp
) {
    if (!guild_id || !user_id || !json_body) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client,
        "PATCH",
        json_body,
        audit_log_reason,
        out_resp,
        "/guilds/%s/members/%s",
        guild_id,
        user_id
    );
}

veiled_error_t veiled_modify_guild_member_flags(
    veiled_client_t *client,
    const char *guild_id,
    const char *user_id,
    uint64_t flags,
    const char *audit_log_reason,
    veiled_response_t *out_resp
) {
    if (!guild_id || !user_id) {
        return VEILED_ERR_INVALID_ARG;
    }
    char body[64];
    snprintf(body, sizeof(body), "{\"flags\":%" PRIu64 "}", flags);
    return veiled_modify_guild_member(client, guild_id, user_id, body, audit_log_reason, out_resp);
}

veiled_error_t veiled_remove_guild_member(
    veiled_client_t *client,
    const char *guild_id,
    const char *user_id,
    const char *audit_log_reason,
    veiled_response_t *out_resp
) {
    if (!guild_id || !user_id) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client, "DELETE", NULL, audit_log_reason, out_resp, "/guilds/%s/members/%s", guild_id, user_id
    );
}

veiled_error_t veiled_bulk_guild_ban(
    veiled_client_t *client,
    const char *guild_id,
    const char *json_body,
    const char *audit_log_reason,
    veiled_response_t *out_resp
) {
    if (!guild_id || !json_body) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client, "POST", json_body, audit_log_reason, out_resp, "/guilds/%s/bulk-ban", guild_id
    );
}

veiled_error_t veiled_get_guild_prune_count(
    veiled_client_t *client,
    const char *guild_id,
    int days,
    veiled_response_t *out_resp
) {
    if (!guild_id) {
        return VEILED_ERR_INVALID_ARG;
    }
    if (days > 0) {
        return veiled_req_fmt(
            client, "GET", NULL, NULL, out_resp, "/guilds/%s/prune?days=%d", guild_id, days
        );
    }
    return veiled_req_fmt(client, "GET", NULL, NULL, out_resp, "/guilds/%s/prune", guild_id);
}

veiled_error_t veiled_begin_guild_prune(
    veiled_client_t *client,
    const char *guild_id,
    const char *json_body,
    const char *audit_log_reason,
    veiled_response_t *out_resp
) {
    if (!guild_id || !json_body) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client, "POST", json_body, audit_log_reason, out_resp, "/guilds/%s/prune", guild_id
    );
}

veiled_error_t veiled_list_guild_soundboard_sounds(
    veiled_client_t *client,
    const char *guild_id,
    veiled_response_t *out_resp
) {
    if (!guild_id) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client, "GET", NULL, NULL, out_resp, "/guilds/%s/soundboard-sounds", guild_id
    );
}

veiled_error_t veiled_get_guild_soundboard_sound(
    veiled_client_t *client,
    const char *guild_id,
    const char *sound_id,
    veiled_response_t *out_resp
) {
    if (!guild_id || !sound_id) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client, "GET", NULL, NULL, out_resp, "/guilds/%s/soundboard-sounds/%s", guild_id, sound_id
    );
}

veiled_error_t veiled_create_guild_soundboard_sound(
    veiled_client_t *client,
    const char *guild_id,
    const char *json_body,
    const char *audit_log_reason,
    veiled_response_t *out_resp
) {
    if (!guild_id || !json_body) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client,
        "POST",
        json_body,
        audit_log_reason,
        out_resp,
        "/guilds/%s/soundboard-sounds",
        guild_id
    );
}

veiled_error_t veiled_create_guild_soundboard_sound_with_volume(
    veiled_client_t *client,
    const char *guild_id,
    const char *name,
    const char *sound_data_uri,
    double volume,
    const char *emoji_id,
    const char *emoji_name,
    const char *audit_log_reason,
    veiled_response_t *out_resp
) {
    if (!guild_id || !name || !sound_data_uri || !isfinite(volume) || volume < 0.0 || volume > 1.0) {
        return VEILED_ERR_INVALID_ARG;
    }
    char *esc_name = veiled_json_escape_string(name);
    char *esc_sound = veiled_json_escape_string(sound_data_uri);
    char *esc_emoji_id = emoji_id ? veiled_json_escape_string(emoji_id) : NULL;
    char *esc_emoji_name = emoji_name ? veiled_json_escape_string(emoji_name) : NULL;

    if (!esc_name || !esc_sound || (emoji_id && !esc_emoji_id) || (emoji_name && !esc_emoji_name)) {
        free(esc_name);
        free(esc_sound);
        free(esc_emoji_id);
        free(esc_emoji_name);
        return VEILED_ERR_NOMEM;
    }

    char *body = NULL;
    if (esc_emoji_id && esc_emoji_name) {
        body = veiled_format_alloc(
            "{\"name\":\"%s\",\"sound\":\"%s\",\"volume\":%.6g,\"emoji_id\":\"%s\",\"emoji_name\":\"%s\"}",
            esc_name,
            esc_sound,
            volume,
            esc_emoji_id,
            esc_emoji_name
        );
    } else if (esc_emoji_id) {
        body = veiled_format_alloc(
            "{\"name\":\"%s\",\"sound\":\"%s\",\"volume\":%.6g,\"emoji_id\":\"%s\"}",
            esc_name,
            esc_sound,
            volume,
            esc_emoji_id
        );
    } else if (esc_emoji_name) {
        body = veiled_format_alloc(
            "{\"name\":\"%s\",\"sound\":\"%s\",\"volume\":%.6g,\"emoji_name\":\"%s\"}",
            esc_name,
            esc_sound,
            volume,
            esc_emoji_name
        );
    } else {
        body = veiled_format_alloc(
            "{\"name\":\"%s\",\"sound\":\"%s\",\"volume\":%.6g}",
            esc_name,
            esc_sound,
            volume
        );
    }

    free(esc_name);
    free(esc_sound);
    free(esc_emoji_id);
    free(esc_emoji_name);

    if (!body) {
        return VEILED_ERR_NOMEM;
    }
    veiled_error_t err =
        veiled_create_guild_soundboard_sound(client, guild_id, body, audit_log_reason, out_resp);
    free(body);
    return err;
}

veiled_error_t veiled_modify_guild_soundboard_sound(
    veiled_client_t *client,
    const char *guild_id,
    const char *sound_id,
    const char *json_body,
    const char *audit_log_reason,
    veiled_response_t *out_resp
) {
    if (!guild_id || !sound_id || !json_body) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client,
        "PATCH",
        json_body,
        audit_log_reason,
        out_resp,
        "/guilds/%s/soundboard-sounds/%s",
        guild_id,
        sound_id
    );
}

veiled_error_t veiled_delete_guild_soundboard_sound(
    veiled_client_t *client,
    const char *guild_id,
    const char *sound_id,
    const char *audit_log_reason,
    veiled_response_t *out_resp
) {
    if (!guild_id || !sound_id) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client,
        "DELETE",
        NULL,
        audit_log_reason,
        out_resp,
        "/guilds/%s/soundboard-sounds/%s",
        guild_id,
        sound_id
    );
}

veiled_error_t veiled_send_soundboard_sound(
    veiled_client_t *client,
    const char *channel_id,
    const char *json_body,
    veiled_response_t *out_resp
) {
    if (!channel_id || !json_body) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client,
        "POST",
        json_body,
        NULL,
        out_resp,
        "/channels/%s/send-soundboard-sound",
        channel_id
    );
}

veiled_error_t veiled_list_automod_rules(
    veiled_client_t *client,
    const char *guild_id,
    veiled_response_t *out_resp
) {
    if (!guild_id) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client, "GET", NULL, NULL, out_resp, "/guilds/%s/auto-moderation/rules", guild_id
    );
}

veiled_error_t veiled_get_automod_rule(
    veiled_client_t *client,
    const char *guild_id,
    const char *rule_id,
    veiled_response_t *out_resp
) {
    if (!guild_id || !rule_id) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client,
        "GET",
        NULL,
        NULL,
        out_resp,
        "/guilds/%s/auto-moderation/rules/%s",
        guild_id,
        rule_id
    );
}

veiled_error_t veiled_create_automod_rule(
    veiled_client_t *client,
    const char *guild_id,
    const char *json_body,
    const char *audit_log_reason,
    veiled_response_t *out_resp
) {
    if (!guild_id || !json_body) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client,
        "POST",
        json_body,
        audit_log_reason,
        out_resp,
        "/guilds/%s/auto-moderation/rules",
        guild_id
    );
}

veiled_error_t veiled_modify_automod_rule(
    veiled_client_t *client,
    const char *guild_id,
    const char *rule_id,
    const char *json_body,
    const char *audit_log_reason,
    veiled_response_t *out_resp
) {
    if (!guild_id || !rule_id || !json_body) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client,
        "PATCH",
        json_body,
        audit_log_reason,
        out_resp,
        "/guilds/%s/auto-moderation/rules/%s",
        guild_id,
        rule_id
    );
}

veiled_error_t veiled_delete_automod_rule(
    veiled_client_t *client,
    const char *guild_id,
    const char *rule_id,
    const char *audit_log_reason,
    veiled_response_t *out_resp
) {
    if (!guild_id || !rule_id) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client,
        "DELETE",
        NULL,
        audit_log_reason,
        out_resp,
        "/guilds/%s/auto-moderation/rules/%s",
        guild_id,
        rule_id
    );
}

veiled_error_t veiled_get_guild_audit_log(
    veiled_client_t *client,
    const char *guild_id,
    const char *query_params,
    veiled_response_t *out_resp
) {
    if (!guild_id) {
        return VEILED_ERR_INVALID_ARG;
    }
    if (query_params && query_params[0] != '\0') {
        const char *q = query_params[0] == '?' ? query_params + 1 : query_params;
        return veiled_req_fmt(
            client, "GET", NULL, NULL, out_resp, "/guilds/%s/audit-logs?%s", guild_id, q
        );
    }
    return veiled_req_fmt(client, "GET", NULL, NULL, out_resp, "/guilds/%s/audit-logs", guild_id);
}

veiled_error_t veiled_create_stage_instance(
    veiled_client_t *client,
    const char *json_body,
    const char *audit_log_reason,
    veiled_response_t *out_resp
) {
    if (!json_body) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_rest_request(
        client, "POST", "/stage-instances", json_body, audit_log_reason, out_resp
    );
}

veiled_error_t veiled_get_stage_instance(
    veiled_client_t *client,
    const char *channel_id,
    veiled_response_t *out_resp
) {
    if (!channel_id) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(client, "GET", NULL, NULL, out_resp, "/stage-instances/%s", channel_id);
}

veiled_error_t veiled_modify_stage_instance(
    veiled_client_t *client,
    const char *channel_id,
    const char *json_body,
    const char *audit_log_reason,
    veiled_response_t *out_resp
) {
    if (!channel_id || !json_body) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client, "PATCH", json_body, audit_log_reason, out_resp, "/stage-instances/%s", channel_id
    );
}

veiled_error_t veiled_delete_stage_instance(
    veiled_client_t *client,
    const char *channel_id,
    const char *audit_log_reason,
    veiled_response_t *out_resp
) {
    if (!channel_id) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client, "DELETE", NULL, audit_log_reason, out_resp, "/stage-instances/%s", channel_id
    );
}

veiled_error_t veiled_create_webhook(
    veiled_client_t *client,
    const char *channel_id,
    const char *json_body,
    const char *audit_log_reason,
    veiled_response_t *out_resp
) {
    if (!channel_id || !json_body) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client, "POST", json_body, audit_log_reason, out_resp, "/channels/%s/webhooks", channel_id
    );
}

veiled_error_t veiled_get_channel_webhooks(
    veiled_client_t *client,
    const char *channel_id,
    veiled_response_t *out_resp
) {
    if (!channel_id) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(client, "GET", NULL, NULL, out_resp, "/channels/%s/webhooks", channel_id);
}

veiled_error_t veiled_get_guild_webhooks(
    veiled_client_t *client,
    const char *guild_id,
    veiled_response_t *out_resp
) {
    if (!guild_id) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(client, "GET", NULL, NULL, out_resp, "/guilds/%s/webhooks", guild_id);
}

veiled_error_t veiled_get_webhook(
    veiled_client_t *client,
    const char *webhook_id,
    veiled_response_t *out_resp
) {
    if (!webhook_id) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(client, "GET", NULL, NULL, out_resp, "/webhooks/%s", webhook_id);
}

veiled_error_t veiled_modify_webhook(
    veiled_client_t *client,
    const char *webhook_id,
    const char *json_body,
    const char *audit_log_reason,
    veiled_response_t *out_resp
) {
    if (!webhook_id || !json_body) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client, "PATCH", json_body, audit_log_reason, out_resp, "/webhooks/%s", webhook_id
    );
}

veiled_error_t veiled_delete_webhook(
    veiled_client_t *client,
    const char *webhook_id,
    const char *audit_log_reason,
    veiled_response_t *out_resp
) {
    if (!webhook_id) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client, "DELETE", NULL, audit_log_reason, out_resp, "/webhooks/%s", webhook_id
    );
}

veiled_error_t veiled_execute_webhook(
    veiled_client_t *client,
    const char *webhook_id,
    const char *webhook_token,
    bool wait,
    const char *json_body,
    veiled_response_t *out_resp
) {
    if (!webhook_id || !webhook_token || !json_body) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client,
        "POST",
        json_body,
        NULL,
        out_resp,
        "/webhooks/%s/%s?wait=%s",
        webhook_id,
        webhook_token,
        wait ? "true" : "false"
    );
}

veiled_error_t veiled_get_role_connection_metadata(
    veiled_client_t *client,
    const char *application_id,
    veiled_response_t *out_resp
) {
    if (!application_id) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client,
        "GET",
        NULL,
        NULL,
        out_resp,
        "/applications/%s/role-connections/metadata",
        application_id
    );
}

veiled_error_t veiled_update_role_connection_metadata(
    veiled_client_t *client,
    const char *application_id,
    const char *json_body,
    veiled_response_t *out_resp
) {
    if (!application_id || !json_body) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client,
        "PUT",
        json_body,
        NULL,
        out_resp,
        "/applications/%s/role-connections/metadata",
        application_id
    );
}

veiled_error_t veiled_list_entitlements(
    veiled_client_t *client,
    const char *application_id,
    veiled_response_t *out_resp
) {
    if (!application_id) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client, "GET", NULL, NULL, out_resp, "/applications/%s/entitlements", application_id
    );
}

veiled_error_t veiled_create_test_entitlement(
    veiled_client_t *client,
    const char *application_id,
    const char *json_body,
    veiled_response_t *out_resp
) {
    if (!application_id || !json_body) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client, "POST", json_body, NULL, out_resp, "/applications/%s/entitlements", application_id
    );
}

veiled_error_t veiled_delete_test_entitlement(
    veiled_client_t *client,
    const char *application_id,
    const char *entitlement_id,
    veiled_response_t *out_resp
) {
    if (!application_id || !entitlement_id) {
        return VEILED_ERR_INVALID_ARG;
    }
    return veiled_req_fmt(
        client,
        "DELETE",
        NULL,
        NULL,
        out_resp,
        "/applications/%s/entitlements/%s",
        application_id,
        entitlement_id
    );
}
