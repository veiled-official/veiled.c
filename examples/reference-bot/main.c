#include "veiled/compat_concord.h"
#include "veiled/gateway.h"
#include "veiled/veiled.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    const char *token = getenv("VEILED_TOKEN");
    if (!token || token[0] == '\0') {
        fprintf(stderr, "Error: VEILED_TOKEN environment variable is required.\n");
        return 1;
    }

    const char *api_base = getenv("VEILED_API_BASE");
    const char *channel_id = getenv("VEILED_CHANNEL_ID");

    if (veiled_global_init() != VEILED_OK) {
        fprintf(stderr, "Error: failed to initialize libveiled.\n");
        return 1;
    }

    veiled_client_config_t cfg = {
        .token = token,
        .base_url = api_base ? api_base : VEILED_DEFAULT_API_BASE,
        .user_agent = NULL,
        .auth_prefix = "Bot",
        .timeout_ms = 15000L,
        .max_retries = 5
    };

    veiled_client_t *client = veiled_client_create(&cfg);
    if (!client) {
        fprintf(stderr, "Error: failed to create veiled client.\n");
        veiled_global_cleanup();
        return 1;
    }

    veiled_response_t resp = {0};
    veiled_error_t err = veiled_get_current_user(client, &resp);
    if (err != VEILED_OK) {
        fprintf(
            stderr,
            "GET /users/@me failed: %s (HTTP %ld)\n%s\n",
            veiled_strerror(err),
            resp.status_code,
            resp.body ? resp.body : ""
        );
        veiled_response_free(&resp);
        veiled_client_destroy(client);
        veiled_global_cleanup();
        return 1;
    }
    printf("[REST] Authenticated /users/@me (HTTP %ld): %s\n", resp.status_code, resp.body ? resp.body : "");
    veiled_response_free(&resp);

    err = veiled_get_gateway_bot(client, &resp);
    if (err == VEILED_OK) {
        printf("[REST] /gateway/bot (HTTP %ld): %s\n", resp.status_code, resp.body ? resp.body : "");
    } else {
        fprintf(stderr, "[REST] /gateway/bot returned HTTP %ld (%s)\n", resp.status_code, veiled_strerror(err));
    }
    veiled_response_free(&resp);

    char *gw_url = veiled_gateway_build_url(NULL, true);
    char *identify_json = veiled_gateway_build_identify(token, 513ULL, "linux", "veiled-c", "reference-bot");
    if (gw_url && identify_json) {
        printf("[Gateway] Target URL: %s\n", gw_url);
        printf("[Gateway] Prepared IDENTIFY payload (%zu bytes)\n", strlen(identify_json));
    }
    veiled_free(gw_url);
    veiled_free(identify_json);

    char rewritten[256];
    if (veiled_concord_rewrite_url(
            "https://discord.com/api/v10/users/@me", rewritten, sizeof(rewritten)
        ) == VEILED_OK) {
        printf("[Concord Compat] Rewritten URL: %s\n", rewritten);
    }

    if (channel_id && channel_id[0] != '\0') {
        err = veiled_create_message(
            client,
            channel_id,
            "{\"content\":\"Hello from veiled-c reference bot!\"}",
            &resp
        );
        printf(
            "[REST] POST /channels/%s/messages -> HTTP %ld (%s)\n",
            channel_id,
            resp.status_code,
            veiled_strerror(err)
        );
        veiled_response_free(&resp);
    }

    veiled_client_destroy(client);
    veiled_global_cleanup();
    return 0;
}
