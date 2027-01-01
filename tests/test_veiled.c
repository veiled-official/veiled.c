#define _POSIX_C_SOURCE 200809L

#include "veiled/compat_concord.h"
#include "veiled/ed25519.h"
#include "veiled/gateway.h"
#include "veiled/veiled.h"

#include <arpa/inet.h>
#undef NDEBUG
#include <assert.h>
#include <netinet/in.h>
#include <openssl/evp.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <zlib.h>

static void bytes_to_hex(const uint8_t *in, size_t len, char *out) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2] = hex[(in[i] >> 4) & 0x0F];
        out[i * 2 + 1] = hex[in[i] & 0x0F];
    }
    out[len * 2] = '\0';
}

static void test_ed25519_verification(void) {
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
    assert(kctx != NULL);
    assert(EVP_PKEY_keygen_init(kctx) == 1);

    EVP_PKEY *pkey = NULL;
    assert(EVP_PKEY_keygen(kctx, &pkey) == 1);
    EVP_PKEY_CTX_free(kctx);

    uint8_t raw_pub[32];
    size_t raw_pub_len = sizeof(raw_pub);
    assert(EVP_PKEY_get_raw_public_key(pkey, raw_pub, &raw_pub_len) == 1);
    assert(raw_pub_len == 32);

    const char *timestamp = "1735689600";
    const char *body = "{\"type\":1,\"id\":\"900001\"}";
    size_t ts_len = strlen(timestamp);
    size_t body_len = strlen(body);

    uint8_t msg[128];
    assert(ts_len + body_len <= sizeof(msg));
    memcpy(msg, timestamp, ts_len);
    memcpy(msg + ts_len, body, body_len);

    uint8_t sig[64];
    size_t sig_len = sizeof(sig);
    EVP_MD_CTX *sctx = EVP_MD_CTX_new();
    assert(sctx != NULL);
    assert(EVP_DigestSignInit(sctx, NULL, NULL, NULL, pkey) == 1);
    assert(EVP_DigestSign(sctx, sig, &sig_len, msg, ts_len + body_len) == 1);
    assert(sig_len == 64);
    EVP_MD_CTX_free(sctx);
    EVP_PKEY_free(pkey);

    char pub_hex[65];
    char sig_hex[129];
    bytes_to_hex(raw_pub, 32, pub_hex);
    bytes_to_hex(sig, 64, sig_hex);

    assert(veiled_verify_interaction_signature(
        pub_hex, sig_hex, timestamp, (const uint8_t *)body, body_len
    ));

    const char *bad_body = "{\"type\":2,\"id\":\"900001\"}";
    assert(!veiled_verify_interaction_signature(
        pub_hex, sig_hex, timestamp, (const uint8_t *)bad_body, strlen(bad_body)
    ));

    assert(!veiled_verify_interaction_signature(
        pub_hex, sig_hex, "1735689601", (const uint8_t *)body, body_len
    ));

    sig_hex[0] = (sig_hex[0] == 'a') ? 'b' : 'a';
    assert(!veiled_verify_interaction_signature(
        pub_hex, sig_hex, timestamp, (const uint8_t *)body, body_len
    ));

    assert(!veiled_verify_interaction_signature(
        "deadbeef", sig_hex, timestamp, (const uint8_t *)body, body_len
    ));
    assert(!veiled_verify_interaction_signature(
        NULL, sig_hex, timestamp, (const uint8_t *)body, body_len
    ));

    printf("[PASS] test_ed25519_verification\n");
}

static size_t deflate_sync_flush(z_stream *def, const char *input, uint8_t *out, size_t out_cap) {
    def->next_in = (Bytef *)input;
    def->avail_in = (uInt)strlen(input);
    def->next_out = out;
    def->avail_out = (uInt)out_cap;
    int rc = deflate(def, Z_SYNC_FLUSH);
    assert(rc == Z_OK);
    assert(def->avail_in == 0);
    return out_cap - (size_t)def->avail_out;
}

static void test_gateway_zlib_stream_and_builders(void) {
    veiled_zlib_inflater_t *inflater = veiled_zlib_inflater_create();
    assert(inflater != NULL);

    z_stream def;
    memset(&def, 0, sizeof(def));
    assert(deflateInit(&def, Z_DEFAULT_COMPRESSION) == Z_OK);

    const char *msg1 = "{\"op\":10,\"d\":{\"heartbeat_interval\":41250}}";
    const char *msg2 =
        "{\"op\":0,\"s\":1,\"t\":\"READY\",\"d\":{\"v\":10,\"session_id\":\"sess_abc123\"}}";

    uint8_t comp1[512];
    size_t comp1_len = deflate_sync_flush(&def, msg1, comp1, sizeof(comp1));
    assert(comp1_len >= 4);

    size_t split = comp1_len / 2;
    char *out = NULL;
    size_t out_len = 0;

    assert(veiled_zlib_inflater_push(inflater, comp1, split, &out, &out_len) == VEILED_OK);
    assert(out == NULL);
    assert(out_len == 0);

    assert(veiled_zlib_inflater_push(
               inflater, comp1 + split, comp1_len - split, &out, &out_len
           ) == VEILED_OK);
    assert(out != NULL);
    assert(out_len == strlen(msg1));
    assert(strcmp(out, msg1) == 0);
    veiled_free(out);

    uint8_t comp2[512];
    size_t comp2_len = deflate_sync_flush(&def, msg2, comp2, sizeof(comp2));
    assert(veiled_zlib_inflater_push(inflater, comp2, comp2_len, &out, &out_len) == VEILED_OK);
    assert(out != NULL);
    assert(out_len == strlen(msg2));
    assert(strcmp(out, msg2) == 0);
    veiled_free(out);

    deflateEnd(&def);
    assert(veiled_zlib_inflater_reset(inflater) == VEILED_OK);
    veiled_zlib_inflater_destroy(inflater);

    char *url1 = veiled_gateway_build_url(NULL, true);
    assert(url1 != NULL);
    assert(strcmp(url1, VEILED_DEFAULT_GATEWAY_URL) == 0);
    veiled_free(url1);

    char *url2 = veiled_gateway_build_url("wss://gw.example.com", false);
    assert(url2 != NULL);
    assert(strcmp(url2, "wss://gw.example.com/?v=10&encoding=json") == 0);
    veiled_free(url2);

    char *identify = veiled_gateway_build_identify("tok\"123", 513ULL, "linux", "veiled-c", "ci");
    assert(identify != NULL);
    assert(strstr(identify, "\"op\":2") != NULL);
    assert(strstr(identify, "\"token\":\"tok\\\"123\"") != NULL);
    assert(strstr(identify, "\"intents\":513") != NULL);
    veiled_free(identify);

    char *hb_null = veiled_gateway_build_heartbeat(-1);
    assert(hb_null != NULL);
    assert(strcmp(hb_null, "{\"op\":1,\"d\":null}") == 0);
    veiled_free(hb_null);

    char *hb_seq = veiled_gateway_build_heartbeat(42);
    assert(hb_seq != NULL);
    assert(strcmp(hb_seq, "{\"op\":1,\"d\":42}") == 0);
    veiled_free(hb_seq);

    char *resume = veiled_gateway_build_resume("tok", "sess_42", 99);
    assert(resume != NULL);
    assert(strcmp(resume, "{\"op\":6,\"d\":{\"token\":\"tok\",\"session_id\":\"sess_42\",\"seq\":99}}") == 0);
    veiled_free(resume);

    char *vsu_join = veiled_gateway_build_voice_state_update("100", "200", true, false);
    assert(vsu_join != NULL);
    assert(strcmp(
               vsu_join,
               "{\"op\":4,\"d\":{\"guild_id\":\"100\",\"channel_id\":\"200\","
               "\"self_mute\":true,\"self_deaf\":false}}"
           ) == 0);
    veiled_free(vsu_join);

    char *vsu_leave = veiled_gateway_build_voice_state_update("100", NULL, false, false);
    assert(vsu_leave != NULL);
    assert(strcmp(
               vsu_leave,
               "{\"op\":4,\"d\":{\"guild_id\":\"100\",\"channel_id\":null,"
               "\"self_mute\":false,\"self_deaf\":false}}"
           ) == 0);
    veiled_free(vsu_leave);

    printf("[PASS] test_gateway_zlib_stream_and_builders\n");
}

static void test_concord_compat(void) {
    assert(strcmp(VEILED_CONCORD_API_BASE, "https://api.veiled.lol/api/v10") == 0);
    assert(strcmp(
               VEILED_CONCORD_GATEWAY_URL,
               "wss://gateway.veiled.lol/?v=10&encoding=json&compress=zlib-stream"
           ) == 0);
    assert(strcmp(VEILED_CONCORD_CDN_BASE, "https://cdn.veiled.lol") == 0);

    char buf[256];
    assert(veiled_concord_rewrite_url(
               "https://discord.com/api/v10/channels/123/messages", buf, sizeof(buf)
           ) == VEILED_OK);
    assert(strcmp(buf, "https://api.veiled.lol/api/v10/channels/123/messages") == 0);

    assert(veiled_concord_rewrite_url(
               "https://canary.discord.com/api/v10/users/@me", buf, sizeof(buf)
           ) == VEILED_OK);
    assert(strcmp(buf, "https://api.veiled.lol/api/v10/users/@me") == 0);

    assert(veiled_concord_rewrite_url(
               "wss://gateway.discord.gg/?v=10&encoding=json&compress=zlib-stream",
               buf,
               sizeof(buf)
           ) == VEILED_OK);
    assert(strcmp(buf, VEILED_CONCORD_GATEWAY_URL) == 0);

    assert(veiled_concord_rewrite_url(
               "https://cdn.discordapp.com/avatars/1/abc.png", buf, sizeof(buf)
           ) == VEILED_OK);
    assert(strcmp(buf, "https://cdn.veiled.lol/avatars/1/abc.png") == 0);

    assert(veiled_concord_rewrite_url(
               "https://example.org/custom/path", buf, sizeof(buf)
           ) == VEILED_OK);
    assert(strcmp(buf, "https://example.org/custom/path") == 0);

    char tiny[8];
    assert(veiled_concord_rewrite_url(
               "https://discord.com/api/v10/users/@me", tiny, sizeof(tiny)
           ) == VEILED_ERR_BUFFER_TOO_SMALL);

    printf("[PASS] test_concord_compat\n");
}

typedef struct mock_server {
    int listen_fd;
    uint16_t port;
    int expected_requests;
    int handled_requests;
    int rate_limit_hdr_hits;
    int rate_limit_json_hits;
    bool saw_auth_header;
    bool saw_audit_reason;
    bool saw_soundboard_float;
} mock_server_t;

static void send_all(int fd, const char *data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, data + sent, len - sent, 0);
        if (n <= 0) {
            break;
        }
        sent += (size_t)n;
    }
}

static void *mock_server_thread(void *arg) {
    mock_server_t *srv = (mock_server_t *)arg;

    for (int i = 0; i < srv->expected_requests; i++) {
        int cfd = accept(srv->listen_fd, NULL, NULL);
        if (cfd < 0) {
            break;
        }

        char req[4096];
        size_t used = 0;
        memset(req, 0, sizeof(req));
        while (used < sizeof(req) - 1) {
            ssize_t n = recv(cfd, req + used, sizeof(req) - 1 - used, 0);
            if (n <= 0) {
                break;
            }
            used += (size_t)n;
            req[used] = '\0';
            char *hdr_end = strstr(req, "\r\n\r\n");
            if (hdr_end) {
                size_t content_len = 0;
                const char *cl = strstr(req, "Content-Length:");
                if (!cl) {
                    cl = strstr(req, "content-length:");
                }
                if (cl) {
                    content_len = (size_t)strtoul(cl + 15, NULL, 10);
                }
                size_t hdr_bytes = (size_t)(hdr_end - req) + 4;
                if (used >= hdr_bytes + content_len) {
                    break;
                }
            }
        }

        srv->handled_requests++;

        if (strstr(req, "Authorization: Bot test_token_123") != NULL) {
            srv->saw_auth_header = true;
        }

        const char *status = "200 OK";
        const char *extra_hdr = "";
        const char *resp_body = "{\"ok\":true}";

        if (strncmp(req, "GET /api/v10/users/@me ", 23) == 0) {
            resp_body = "{\"id\":\"1001\",\"username\":\"veiled-c-bot\",\"bot\":true}";
        } else if (strncmp(req, "GET /api/v10/guilds/4291 ", 25) == 0) {
            srv->rate_limit_hdr_hits++;
            if (srv->rate_limit_hdr_hits == 1) {
                status = "429 Too Many Requests";
                extra_hdr = "Retry-After: 0.05\r\n";
                resp_body = "{\"message\":\"You are being rate limited.\"}";
            } else {
                resp_body = "{\"id\":\"4291\",\"name\":\"RateLimitHeaderGuild\"}";
            }
        } else if (strncmp(req, "GET /api/v10/guilds/4292 ", 25) == 0) {
            srv->rate_limit_json_hits++;
            if (srv->rate_limit_json_hits == 1) {
                status = "429 Too Many Requests";
                resp_body = "{\"message\":\"Rate limited\",\"retry_after\":0.05}";
            } else {
                resp_body = "{\"id\":\"4292\",\"name\":\"RateLimitJsonGuild\"}";
            }
        } else if (strncmp(req, "PATCH /api/v10/guilds/100/members/200 ", 38) == 0) {
            if (strstr(req, "X-Audit-Log-Reason: Verified%20member%20flags") != NULL) {
                srv->saw_audit_reason = true;
            }
            resp_body = "{\"user\":{\"id\":\"200\"},\"flags\":4}";
        } else if (strncmp(req, "POST /api/v10/guilds/100/soundboard-sounds ", 43) == 0) {
            if (strstr(req, "\"volume\":0.75") != NULL) {
                srv->saw_soundboard_float = true;
            }
            status = "201 Created";
            resp_body = "{\"sound_id\":\"777\",\"name\":\"airhorn\",\"volume\":0.75}";
        } else if (strncmp(req, "POST /api/v10/channels/300/messages ", 36) == 0) {
            resp_body = "{\"id\":\"500\",\"channel_id\":\"300\",\"content\":\"hi\"}";
        } else if (strncmp(req, "POST /api/v10/guilds/100/bulk-ban ", 34) == 0) {
            resp_body = "{\"banned_users\":[\"201\",\"202\"],\"failed_users\":[]}";
        } else if (strncmp(req, "POST /api/v10/guilds/100/auto-moderation/rules ", 47) == 0) {
            resp_body = "{\"id\":\"801\",\"name\":\"NoSpam\"}";
        } else if (strncmp(req, "POST /api/v10/webhooks/900/tok_wh?wait=true ", 44) == 0) {
            resp_body = "{\"id\":\"901\",\"content\":\"webhook hello\"}";
        } else if (strncmp(req, "POST /api/v10/applications/10/entitlements ", 43) == 0) {
            resp_body = "{\"id\":\"950\",\"sku_id\":\"951\"}";
        } else if (strncmp(req, "PUT /api/v10/applications/10/guilds/100/commands/55/permissions ", 64) == 0) {
            resp_body = "{\"id\":\"55\",\"permissions\":[]}";
        }

        char resp[2048];
        int resp_len = snprintf(
            resp,
            sizeof(resp),
            "HTTP/1.1 %s\r\n"
            "Content-Type: application/json\r\n"
            "%s"
            "Content-Length: %zu\r\n"
            "Connection: close\r\n"
            "\r\n"
            "%s",
            status,
            extra_hdr,
            strlen(resp_body),
            resp_body
        );
        assert(resp_len > 0 && (size_t)resp_len < sizeof(resp));
        send_all(cfd, resp, (size_t)resp_len);
        close(cfd);
    }

    return NULL;
}

static void test_rest_loopback_and_429_retry(void) {
    mock_server_t srv;
    memset(&srv, 0, sizeof(srv));

    srv.listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(srv.listen_fd >= 0);

    int opt = 1;
    setsockopt(srv.listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;

    assert(bind(srv.listen_fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    assert(listen(srv.listen_fd, 16) == 0);

    socklen_t alen = sizeof(addr);
    assert(getsockname(srv.listen_fd, (struct sockaddr *)&addr, &alen) == 0);
    srv.port = ntohs(addr.sin_port);

    srv.expected_requests = 13;

    pthread_t th;
    assert(pthread_create(&th, NULL, mock_server_thread, &srv) == 0);

    char base_url[128];
    snprintf(base_url, sizeof(base_url), "http://127.0.0.1:%u/api/v10", (unsigned int)srv.port);

    veiled_client_config_t cfg = {
        .token = "test_token_123",
        .base_url = base_url,
        .user_agent = NULL,
        .auth_prefix = "Bot",
        .timeout_ms = 5000L,
        .max_retries = 3
    };
    veiled_client_t *client = veiled_client_create(&cfg);
    assert(client != NULL);

    veiled_response_t resp = {0};

    assert(veiled_get_current_user(client, &resp) == VEILED_OK);
    assert(resp.status_code == 200);
    assert(resp.body != NULL && strstr(resp.body, "veiled-c-bot") != NULL);
    veiled_response_free(&resp);

    assert(veiled_get_guild(client, "4291", &resp) == VEILED_OK);
    assert(resp.status_code == 200);
    assert(resp.body != NULL && strstr(resp.body, "RateLimitHeaderGuild") != NULL);
    veiled_response_free(&resp);

    assert(veiled_get_guild(client, "4292", &resp) == VEILED_OK);
    assert(resp.status_code == 200);
    assert(resp.body != NULL && strstr(resp.body, "RateLimitJsonGuild") != NULL);
    veiled_response_free(&resp);

    assert(veiled_modify_guild_member_flags(
               client, "100", "200", 4ULL, "Verified member flags", &resp
           ) == VEILED_OK);
    assert(resp.status_code == 200);
    veiled_response_free(&resp);

    assert(veiled_create_guild_soundboard_sound_with_volume(
               client, "100", "airhorn", "data:audio/ogg;base64,AAAA", 0.75, NULL, NULL, "sfx", &resp
           ) == VEILED_OK);
    assert(resp.status_code == 201);
    veiled_response_free(&resp);

    assert(veiled_create_message(client, "300", "{\"content\":\"hi\"}", &resp) == VEILED_OK);
    assert(resp.status_code == 200);
    veiled_response_free(&resp);

    assert(veiled_bulk_guild_ban(
               client, "100", "{\"user_ids\":[\"201\",\"202\"]}", "raid cleanup", &resp
           ) == VEILED_OK);
    assert(resp.status_code == 200);
    veiled_response_free(&resp);

    assert(veiled_create_automod_rule(
               client, "100", "{\"name\":\"NoSpam\",\"event_type\":1,\"trigger_type\":1}", "policy", &resp
           ) == VEILED_OK);
    assert(resp.status_code == 200);
    veiled_response_free(&resp);

    assert(veiled_execute_webhook(
               client, "900", "tok_wh", true, "{\"content\":\"webhook hello\"}", &resp
           ) == VEILED_OK);
    assert(resp.status_code == 200);
    veiled_response_free(&resp);

    assert(veiled_create_test_entitlement(
               client, "10", "{\"sku_id\":\"951\",\"owner_id\":\"100\",\"owner_type\":1}", &resp
           ) == VEILED_OK);
    assert(resp.status_code == 200);
    veiled_response_free(&resp);

    assert(veiled_edit_command_permissions(
               client, "10", "100", "55", "{\"permissions\":[]}", &resp
           ) == VEILED_OK);
    assert(resp.status_code == 200);
    veiled_response_free(&resp);

    pthread_join(th, NULL);
    close(srv.listen_fd);
    veiled_client_destroy(client);

    assert(srv.handled_requests == 13);
    assert(srv.rate_limit_hdr_hits == 2);
    assert(srv.rate_limit_json_hits == 2);
    assert(srv.saw_auth_header);
    assert(srv.saw_audit_reason);
    assert(srv.saw_soundboard_float);

    printf("[PASS] test_rest_loopback_and_429_retry\n");
}

int main(void) {
    assert(veiled_global_init() == VEILED_OK);

    test_ed25519_verification();
    test_gateway_zlib_stream_and_builders();
    test_concord_compat();
    test_rest_loopback_and_429_retry();

    veiled_global_cleanup();
    printf("All veiled-c tests passed!\n");
    return 0;
}
