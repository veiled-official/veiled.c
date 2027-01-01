#define _POSIX_C_SOURCE 200809L

#include "veiled/veiled.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <netdb.h>
#include <netinet/in.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#ifdef MSG_NOSIGNAL
#define VEILED_SEND_FLAGS MSG_NOSIGNAL
#else
#define VEILED_SEND_FLAGS 0
#endif

static const char VEILED_WS_GUID[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

struct veiled_ws {
    int fd;
    SSL_CTX *ssl_ctx;
    SSL *ssl;
    uint8_t *rbuf;
    size_t rbuf_len;
    size_t rbuf_pos;
    size_t rbuf_cap;
};

static int ws_strncasecmp(const char *a, const char *b, size_t n) {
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

static veiled_error_t ws_write_all(veiled_ws_t *ws, const uint8_t *data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        if (ws->ssl) {
            size_t rem = len - sent;
            int chunk = rem > 16384 ? 16384 : (int)rem;
            int n = SSL_write(ws->ssl, data + sent, chunk);
            if (n <= 0) {
                return VEILED_ERR_NETWORK;
            }
            sent += (size_t)n;
        } else {
            ssize_t n = send(ws->fd, data + sent, len - sent, VEILED_SEND_FLAGS);
            if (n <= 0) {
                return VEILED_ERR_NETWORK;
            }
            sent += (size_t)n;
        }
    }
    return VEILED_OK;
}

static veiled_error_t ws_read_exact(veiled_ws_t *ws, uint8_t *dst, size_t len) {
    size_t got = 0;
    while (got < len) {
        if (ws->rbuf_pos < ws->rbuf_len) {
            size_t avail = ws->rbuf_len - ws->rbuf_pos;
            size_t take = avail < (len - got) ? avail : (len - got);
            if (take > 0) {
                memcpy(dst + got, ws->rbuf + ws->rbuf_pos, take);
                ws->rbuf_pos += take;
                got += take;
            }
            if (ws->rbuf_pos == ws->rbuf_len) {
                ws->rbuf_pos = 0;
                ws->rbuf_len = 0;
            }
            continue;
        }

        if (ws->rbuf_cap < 4096) {
            uint8_t *grown = (uint8_t *)realloc(ws->rbuf, 4096);
            if (!grown) {
                return VEILED_ERR_NOMEM;
            }
            ws->rbuf = grown;
            ws->rbuf_cap = 4096;
        }

        ssize_t n = 0;
        if (ws->ssl) {
            n = SSL_read(ws->ssl, ws->rbuf, (int)ws->rbuf_cap);
        } else {
            n = recv(ws->fd, ws->rbuf, ws->rbuf_cap, 0);
        }
        if (n <= 0) {
            return VEILED_ERR_NETWORK;
        }
        ws->rbuf_pos = 0;
        ws->rbuf_len = (size_t)n;
    }
    return VEILED_OK;
}

static veiled_error_t ws_send_frame(
    veiled_ws_t *ws,
    uint8_t opcode,
    const uint8_t *data,
    size_t len
) {
    if (!ws || ws->fd < 0) {
        return VEILED_ERR_INVALID_ARG;
    }
    if (len > 0 && !data) {
        return VEILED_ERR_INVALID_ARG;
    }

    uint8_t mask[4];
    if (RAND_bytes(mask, (int)sizeof(mask)) != 1) {
        return VEILED_ERR_CRYPTO;
    }

    if (len > SIZE_MAX - 14) {
        return VEILED_ERR_NOMEM;
    }
    uint8_t *frame = (uint8_t *)malloc(14 + len);
    if (!frame) {
        return VEILED_ERR_NOMEM;
    }

    size_t pos = 0;
    frame[pos++] = (uint8_t)(0x80u | (opcode & 0x0Fu));
    if (len <= 125) {
        frame[pos++] = (uint8_t)(0x80u | len);
    } else if (len <= 65535) {
        frame[pos++] = (uint8_t)(0x80u | 126u);
        frame[pos++] = (uint8_t)((len >> 8) & 0xFFu);
        frame[pos++] = (uint8_t)(len & 0xFFu);
    } else {
        frame[pos++] = (uint8_t)(0x80u | 127u);
        uint64_t ulen = (uint64_t)len;
        for (int shift = 56; shift >= 0; shift -= 8) {
            frame[pos++] = (uint8_t)((ulen >> shift) & 0xFFu);
        }
    }

    memcpy(frame + pos, mask, 4);
    pos += 4;

    for (size_t i = 0; i < len; i++) {
        frame[pos + i] = (uint8_t)(data[i] ^ mask[i % 4]);
    }
    pos += len;

    veiled_error_t rc = ws_write_all(ws, frame, pos);
    free(frame);
    return rc;
}

static bool ws_compute_accept(const char *sec_key, char *out_b64, size_t out_cap) {
    if (!sec_key || !out_b64 || out_cap < 32) {
        return false;
    }
    size_t key_len = strlen(sec_key);
    size_t guid_len = strlen(VEILED_WS_GUID);
    size_t total = key_len + guid_len;
    char *combined = (char *)malloc(total + 1);
    if (!combined) {
        return false;
    }
    memcpy(combined, sec_key, key_len);
    memcpy(combined + key_len, VEILED_WS_GUID, guid_len);
    combined[total] = '\0';

    uint8_t digest[20];
    unsigned int dlen = 0;
    int ok = EVP_Digest(combined, total, digest, &dlen, EVP_sha1(), NULL);
    free(combined);
    if (ok != 1 || dlen != 20) {
        return false;
    }

    int b64_len = EVP_EncodeBlock((unsigned char *)out_b64, digest, (int)dlen);
    if (b64_len <= 0 || (size_t)b64_len >= out_cap) {
        return false;
    }
    out_b64[b64_len] = '\0';
    return true;
}

static void ws_free_internal(veiled_ws_t *ws) {
    if (!ws) {
        return;
    }
    if (ws->ssl) {
        SSL_shutdown(ws->ssl);
        SSL_free(ws->ssl);
        ws->ssl = NULL;
    }
    if (ws->ssl_ctx) {
        SSL_CTX_free(ws->ssl_ctx);
        ws->ssl_ctx = NULL;
    }
    if (ws->fd >= 0) {
        shutdown(ws->fd, SHUT_RDWR);
        close(ws->fd);
        ws->fd = -1;
    }
    free(ws->rbuf);
    ws->rbuf = NULL;
    free(ws);
}

veiled_error_t veiled_ws_connect(const char *url, veiled_ws_t **out_ws) {
    if (!url || !out_ws) {
        return VEILED_ERR_INVALID_ARG;
    }
    *out_ws = NULL;

    bool use_tls = false;
    const char *p = NULL;
    if (strncmp(url, "wss://", 6) == 0) {
        use_tls = true;
        p = url + 6;
    } else if (strncmp(url, "ws://", 5) == 0) {
        use_tls = false;
        p = url + 5;
    } else {
        return VEILED_ERR_UNSUPPORTED;
    }

    const char *slash = strchr(p, '/');
    const char *qmark = strchr(p, '?');
    const char *auth_end = p + strlen(p);
    if (slash && slash < auth_end) {
        auth_end = slash;
    }
    if (qmark && qmark < auth_end) {
        auth_end = qmark;
    }
    size_t auth_len = (size_t)(auth_end - p);
    if (auth_len == 0 || auth_len >= 256) {
        return VEILED_ERR_INVALID_ARG;
    }

    char host_header[256];
    memcpy(host_header, p, auth_len);
    host_header[auth_len] = '\0';

    char host[256];
    char port[16];
    memset(host, 0, sizeof(host));
    memset(port, 0, sizeof(port));

    if (host_header[0] == '[') {
        const char *rb = strchr(host_header, ']');
        if (!rb) {
            return VEILED_ERR_INVALID_ARG;
        }
        size_t hlen = (size_t)(rb - (host_header + 1));
        if (hlen == 0 || hlen >= sizeof(host)) {
            return VEILED_ERR_INVALID_ARG;
        }
        memcpy(host, host_header + 1, hlen);
        host[hlen] = '\0';
        if (rb[1] == ':' && rb[2] != '\0') {
            snprintf(port, sizeof(port), "%s", rb + 2);
        } else {
            snprintf(port, sizeof(port), "%s", use_tls ? "443" : "80");
        }
    } else {
        const char *colon = strrchr(host_header, ':');
        if (colon) {
            size_t hlen = (size_t)(colon - host_header);
            if (hlen == 0 || hlen >= sizeof(host)) {
                return VEILED_ERR_INVALID_ARG;
            }
            memcpy(host, host_header, hlen);
            host[hlen] = '\0';
            snprintf(port, sizeof(port), "%s", colon + 1);
        } else {
            snprintf(host, sizeof(host), "%s", host_header);
            snprintf(port, sizeof(port), "%s", use_tls ? "443" : "80");
        }
    }

    char target[1024];
    if (*auth_end == '\0') {
        snprintf(target, sizeof(target), "/");
    } else if (*auth_end == '?') {
        snprintf(target, sizeof(target), "/%s", auth_end);
    } else {
        snprintf(target, sizeof(target), "%s", auth_end);
    }

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *res = NULL;
    if (getaddrinfo(host, port, &hints, &res) != 0 || !res) {
        return VEILED_ERR_NETWORK;
    }

    int fd = -1;
    for (struct addrinfo *rp = res; rp != NULL; rp = rp->ai_next) {
        fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (fd < 0) {
            continue;
        }
        if (connect(fd, rp->ai_addr, rp->ai_addrlen) == 0) {
            break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);

    if (fd < 0) {
        return VEILED_ERR_NETWORK;
    }

    veiled_ws_t *ws = (veiled_ws_t *)calloc(1, sizeof(veiled_ws_t));
    if (!ws) {
        close(fd);
        return VEILED_ERR_NOMEM;
    }
    ws->fd = fd;

    if (use_tls) {
        ws->ssl_ctx = SSL_CTX_new(TLS_client_method());
        if (!ws->ssl_ctx) {
            ws_free_internal(ws);
            return VEILED_ERR_CRYPTO;
        }
        SSL_CTX_set_default_verify_paths(ws->ssl_ctx);
        ws->ssl = SSL_new(ws->ssl_ctx);
        if (!ws->ssl) {
            ws_free_internal(ws);
            return VEILED_ERR_CRYPTO;
        }
        SSL_set_tlsext_host_name(ws->ssl, host);
        SSL_set_fd(ws->ssl, ws->fd);
        if (SSL_connect(ws->ssl) != 1) {
            ws_free_internal(ws);
            return VEILED_ERR_NETWORK;
        }
    }

    uint8_t key_raw[16];
    if (RAND_bytes(key_raw, (int)sizeof(key_raw)) != 1) {
        ws_free_internal(ws);
        return VEILED_ERR_CRYPTO;
    }
    char sec_key[32];
    int key_b64_len = EVP_EncodeBlock((unsigned char *)sec_key, key_raw, (int)sizeof(key_raw));
    if (key_b64_len <= 0) {
        ws_free_internal(ws);
        return VEILED_ERR_CRYPTO;
    }
    sec_key[key_b64_len] = '\0';

    char req[2048];
    int req_len = snprintf(
        req,
        sizeof(req),
        "GET %s HTTP/1.1\r\n"
        "Host: %s\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Key: %s\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "User-Agent: veiled-c/" VEILED_VERSION_STRING " (+https://veiled.lol)\r\n"
        "\r\n",
        target,
        host_header,
        sec_key
    );
    if (req_len <= 0 || (size_t)req_len >= sizeof(req)) {
        ws_free_internal(ws);
        return VEILED_ERR_BUFFER_TOO_SMALL;
    }

    veiled_error_t werr = ws_write_all(ws, (const uint8_t *)req, (size_t)req_len);
    if (werr != VEILED_OK) {
        ws_free_internal(ws);
        return werr;
    }

    size_t resp_cap = 4096;
    size_t resp_len = 0;
    char *resp = (char *)malloc(resp_cap);
    if (!resp) {
        ws_free_internal(ws);
        return VEILED_ERR_NOMEM;
    }

    char *hdr_end = NULL;
    while (!hdr_end) {
        if (resp_len + 1 >= resp_cap) {
            if (resp_cap >= 65536) {
                free(resp);
                ws_free_internal(ws);
                return VEILED_ERR_HTTP;
            }
            resp_cap *= 2;
            char *grown = (char *)realloc(resp, resp_cap);
            if (!grown) {
                free(resp);
                ws_free_internal(ws);
                return VEILED_ERR_NOMEM;
            }
            resp = grown;
        }

        ssize_t n = 0;
        size_t space = resp_cap - resp_len - 1;
        if (ws->ssl) {
            int chunk = space > 16384 ? 16384 : (int)space;
            n = SSL_read(ws->ssl, resp + resp_len, chunk);
        } else {
            n = recv(ws->fd, resp + resp_len, space, 0);
        }
        if (n <= 0) {
            free(resp);
            ws_free_internal(ws);
            return VEILED_ERR_NETWORK;
        }
        resp_len += (size_t)n;
        resp[resp_len] = '\0';
        hdr_end = strstr(resp, "\r\n\r\n");
    }

    size_t hdr_bytes = (size_t)(hdr_end - resp);
    size_t extra_len = resp_len - (hdr_bytes + 4);
    if (extra_len > 0) {
        ws->rbuf = (uint8_t *)malloc(extra_len);
        if (!ws->rbuf) {
            free(resp);
            ws_free_internal(ws);
            return VEILED_ERR_NOMEM;
        }
        memcpy(ws->rbuf, hdr_end + 4, extra_len);
        ws->rbuf_len = extra_len;
        ws->rbuf_cap = extra_len;
        ws->rbuf_pos = 0;
    }

    resp[hdr_bytes] = '\0';

    char *first_crlf = strstr(resp, "\r\n");
    size_t status_len = first_crlf ? (size_t)(first_crlf - resp) : strlen(resp);
    bool is_101 = false;
    for (size_t i = 0; i + 4 <= status_len; i++) {
        if (memcmp(resp + i, " 101", 4) == 0) {
            is_101 = true;
            break;
        }
    }
    if (!is_101) {
        free(resp);
        ws_free_internal(ws);
        return VEILED_ERR_HTTP;
    }

    char expected_accept[64];
    if (!ws_compute_accept(sec_key, expected_accept, sizeof(expected_accept))) {
        free(resp);
        ws_free_internal(ws);
        return VEILED_ERR_CRYPTO;
    }

    bool accept_ok = false;
    const char *line = first_crlf ? first_crlf + 2 : resp + status_len;
    while (*line != '\0') {
        const char *next = strstr(line, "\r\n");
        size_t llen = next ? (size_t)(next - line) : strlen(line);
        if (llen > 21 && ws_strncasecmp(line, "sec-websocket-accept:", 21) == 0) {
            const char *val = line + 21;
            const char *vend = line + llen;
            while (val < vend && isspace((unsigned char)*val)) {
                val++;
            }
            while (vend > val && isspace((unsigned char)*(vend - 1))) {
                vend--;
            }
            size_t vlen = (size_t)(vend - val);
            if (vlen == strlen(expected_accept) &&
                memcmp(val, expected_accept, vlen) == 0) {
                accept_ok = true;
            }
        }
        line = next ? next + 2 : line + llen;
    }

    free(resp);
    if (!accept_ok) {
        ws_free_internal(ws);
        return VEILED_ERR_HTTP;
    }

    *out_ws = ws;
    return VEILED_OK;
}

veiled_error_t veiled_ws_send_text(veiled_ws_t *ws, const char *text, size_t len) {
    if (!ws || (!text && len > 0)) {
        return VEILED_ERR_INVALID_ARG;
    }
    return ws_send_frame(ws, (uint8_t)VEILED_WS_OP_TEXT, (const uint8_t *)text, len);
}

veiled_error_t veiled_ws_recv(
    veiled_ws_t *ws,
    veiled_ws_opcode_t *out_opcode,
    uint8_t **out_payload,
    size_t *out_len
) {
    if (!ws || !out_opcode || !out_payload || !out_len) {
        return VEILED_ERR_INVALID_ARG;
    }
    *out_opcode = VEILED_WS_OP_CONTINUATION;
    *out_payload = NULL;
    *out_len = 0;

    uint8_t *msg_buf = NULL;
    size_t msg_len = 0;
    veiled_ws_opcode_t msg_op = VEILED_WS_OP_CONTINUATION;

    for (;;) {
        uint8_t hdr[2];
        veiled_error_t rc = ws_read_exact(ws, hdr, 2);
        if (rc != VEILED_OK) {
            free(msg_buf);
            return rc;
        }

        bool fin = (hdr[0] & 0x80u) != 0;
        uint8_t op = (uint8_t)(hdr[0] & 0x0Fu);
        bool masked = (hdr[1] & 0x80u) != 0;
        uint64_t plen = (uint64_t)(hdr[1] & 0x7Fu);

        if (plen == 126) {
            uint8_t ext[2];
            rc = ws_read_exact(ws, ext, 2);
            if (rc != VEILED_OK) {
                free(msg_buf);
                return rc;
            }
            plen = ((uint64_t)ext[0] << 8) | (uint64_t)ext[1];
        } else if (plen == 127) {
            uint8_t ext[8];
            rc = ws_read_exact(ws, ext, 8);
            if (rc != VEILED_OK) {
                free(msg_buf);
                return rc;
            }
            plen = 0;
            for (int i = 0; i < 8; i++) {
                plen = (plen << 8) | (uint64_t)ext[i];
            }
        }

        if (plen > 64ULL * 1024ULL * 1024ULL) {
            free(msg_buf);
            return VEILED_ERR_NOMEM;
        }

        uint8_t mask[4] = {0, 0, 0, 0};
        if (masked) {
            rc = ws_read_exact(ws, mask, 4);
            if (rc != VEILED_OK) {
                free(msg_buf);
                return rc;
            }
        }

        size_t chunk_len = (size_t)plen;
        uint8_t *chunk = NULL;
        if (chunk_len > 0) {
            chunk = (uint8_t *)malloc(chunk_len);
            if (!chunk) {
                free(msg_buf);
                return VEILED_ERR_NOMEM;
            }
            rc = ws_read_exact(ws, chunk, chunk_len);
            if (rc != VEILED_OK) {
                free(chunk);
                free(msg_buf);
                return rc;
            }
            if (masked) {
                for (size_t i = 0; i < chunk_len; i++) {
                    chunk[i] ^= mask[i % 4];
                }
            }
        }

        if (op == VEILED_WS_OP_PING) {
            (void)ws_send_frame(ws, (uint8_t)VEILED_WS_OP_PONG, chunk, chunk_len);
            free(chunk);
            continue;
        }
        if (op == VEILED_WS_OP_PONG) {
            free(chunk);
            continue;
        }
        if (op == VEILED_WS_OP_CLOSE) {
            uint8_t close_body[2] = {0x03, 0xE8};
            if (chunk && chunk_len >= 2) {
                close_body[0] = chunk[0];
                close_body[1] = chunk[1];
            }
            (void)ws_send_frame(ws, (uint8_t)VEILED_WS_OP_CLOSE, close_body, 2);
            free(chunk);
            free(msg_buf);
            *out_opcode = VEILED_WS_OP_CLOSE;
            *out_payload = NULL;
            *out_len = 0;
            return VEILED_OK;
        }

        if (op == VEILED_WS_OP_TEXT || op == VEILED_WS_OP_BINARY) {
            msg_op = (veiled_ws_opcode_t)op;
        } else if (op != VEILED_WS_OP_CONTINUATION) {
            free(chunk);
            free(msg_buf);
            return VEILED_ERR_UNSUPPORTED;
        }

        if (chunk_len > 0) {
            if (msg_len > SIZE_MAX - chunk_len - 1) {
                free(chunk);
                free(msg_buf);
                return VEILED_ERR_NOMEM;
            }
            uint8_t *grown = (uint8_t *)realloc(msg_buf, msg_len + chunk_len + 1);
            if (!grown) {
                free(chunk);
                free(msg_buf);
                return VEILED_ERR_NOMEM;
            }
            msg_buf = grown;
            memcpy(msg_buf + msg_len, chunk, chunk_len);
            msg_len += chunk_len;
            msg_buf[msg_len] = '\0';
        }
        free(chunk);

        if (fin) {
            if (!msg_buf) {
                msg_buf = (uint8_t *)calloc(1, 1);
                if (!msg_buf) {
                    return VEILED_ERR_NOMEM;
                }
            }
            *out_opcode = msg_op;
            *out_payload = msg_buf;
            *out_len = msg_len;
            return VEILED_OK;
        }
    }
}

void veiled_ws_close(veiled_ws_t *ws) {
    if (!ws) {
        return;
    }
    if (ws->fd >= 0) {
        uint8_t close_body[2] = {0x03, 0xE8};
        (void)ws_send_frame(ws, (uint8_t)VEILED_WS_OP_CLOSE, close_body, sizeof(close_body));
    }
    ws_free_internal(ws);
}
