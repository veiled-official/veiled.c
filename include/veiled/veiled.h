#ifndef VEILED_VEILED_H
#define VEILED_VEILED_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define VEILED_VERSION_MAJOR 0
#define VEILED_VERSION_MINOR 1
#define VEILED_VERSION_PATCH 0
#define VEILED_VERSION_STRING "0.1.0"

#define VEILED_DEFAULT_API_BASE "https://api.veiled.lol/api/v10"
#define VEILED_DEFAULT_GATEWAY_URL "wss://gateway.veiled.lol/?v=10&encoding=json&compress=zlib-stream"
#define VEILED_DEFAULT_CDN_BASE "https://cdn.veiled.lol"

typedef enum veiled_error {
    VEILED_OK = 0,
    VEILED_ERR_INVALID_ARG = -1,
    VEILED_ERR_NOMEM = -2,
    VEILED_ERR_NETWORK = -3,
    VEILED_ERR_HTTP = -4,
    VEILED_ERR_RATE_LIMITED = -5,
    VEILED_ERR_ZLIB = -6,
    VEILED_ERR_CRYPTO = -7,
    VEILED_ERR_BUFFER_TOO_SMALL = -8,
    VEILED_ERR_UNSUPPORTED = -9
} veiled_error_t;

typedef struct veiled_client_config {
    const char *token;
    const char *base_url;
    const char *user_agent;
    const char *auth_prefix;
    long timeout_ms;
    int max_retries;
} veiled_client_config_t;

typedef struct veiled_client veiled_client_t;

typedef struct veiled_response {
    long status_code;
    char *body;
    size_t body_len;
    double retry_after_sec;
    veiled_error_t error;
} veiled_response_t;

veiled_error_t veiled_global_init(void);
void veiled_global_cleanup(void);

void veiled_free(void *ptr);

const char *veiled_strerror(veiled_error_t err);

veiled_client_t *veiled_client_create(const veiled_client_config_t *config);
void veiled_client_destroy(veiled_client_t *client);

void veiled_response_free(veiled_response_t *resp);

veiled_error_t veiled_rest_request(
    veiled_client_t *client,
    const char *method,
    const char *path,
    const char *json_body,
    const char *audit_log_reason,
    veiled_response_t *out_resp
);

veiled_error_t veiled_get_gateway_bot(veiled_client_t *client, veiled_response_t *out_resp);

veiled_error_t veiled_get_current_user(veiled_client_t *client, veiled_response_t *out_resp);
veiled_error_t veiled_modify_current_user(
    veiled_client_t *client,
    const char *json_body,
    veiled_response_t *out_resp
);
veiled_error_t veiled_get_user(
    veiled_client_t *client,
    const char *user_id,
    veiled_response_t *out_resp
);
veiled_error_t veiled_get_current_user_guilds(veiled_client_t *client, veiled_response_t *out_resp);

veiled_error_t veiled_get_guild(
    veiled_client_t *client,
    const char *guild_id,
    veiled_response_t *out_resp
);
veiled_error_t veiled_modify_guild(
    veiled_client_t *client,
    const char *guild_id,
    const char *json_body,
    const char *audit_log_reason,
    veiled_response_t *out_resp
);
veiled_error_t veiled_get_guild_channels(
    veiled_client_t *client,
    const char *guild_id,
    veiled_response_t *out_resp
);
veiled_error_t veiled_create_guild_channel(
    veiled_client_t *client,
    const char *guild_id,
    const char *json_body,
    const char *audit_log_reason,
    veiled_response_t *out_resp
);

veiled_error_t veiled_get_channel(
    veiled_client_t *client,
    const char *channel_id,
    veiled_response_t *out_resp
);
veiled_error_t veiled_modify_channel(
    veiled_client_t *client,
    const char *channel_id,
    const char *json_body,
    const char *audit_log_reason,
    veiled_response_t *out_resp
);
veiled_error_t veiled_delete_channel(
    veiled_client_t *client,
    const char *channel_id,
    const char *audit_log_reason,
    veiled_response_t *out_resp
);

veiled_error_t veiled_get_channel_messages(
    veiled_client_t *client,
    const char *channel_id,
    int limit,
    veiled_response_t *out_resp
);
veiled_error_t veiled_get_channel_message(
    veiled_client_t *client,
    const char *channel_id,
    const char *message_id,
    veiled_response_t *out_resp
);
veiled_error_t veiled_create_message(
    veiled_client_t *client,
    const char *channel_id,
    const char *json_body,
    veiled_response_t *out_resp
);
veiled_error_t veiled_edit_message(
    veiled_client_t *client,
    const char *channel_id,
    const char *message_id,
    const char *json_body,
    veiled_response_t *out_resp
);
veiled_error_t veiled_delete_message(
    veiled_client_t *client,
    const char *channel_id,
    const char *message_id,
    const char *audit_log_reason,
    veiled_response_t *out_resp
);

veiled_error_t veiled_get_poll_answer_voters(
    veiled_client_t *client,
    const char *channel_id,
    const char *message_id,
    int answer_id,
    veiled_response_t *out_resp
);
veiled_error_t veiled_expire_poll(
    veiled_client_t *client,
    const char *channel_id,
    const char *message_id,
    veiled_response_t *out_resp
);

veiled_error_t veiled_get_global_commands(
    veiled_client_t *client,
    const char *application_id,
    veiled_response_t *out_resp
);
veiled_error_t veiled_create_global_command(
    veiled_client_t *client,
    const char *application_id,
    const char *json_body,
    veiled_response_t *out_resp
);
veiled_error_t veiled_edit_global_command(
    veiled_client_t *client,
    const char *application_id,
    const char *command_id,
    const char *json_body,
    veiled_response_t *out_resp
);
veiled_error_t veiled_delete_global_command(
    veiled_client_t *client,
    const char *application_id,
    const char *command_id,
    veiled_response_t *out_resp
);
veiled_error_t veiled_get_guild_commands(
    veiled_client_t *client,
    const char *application_id,
    const char *guild_id,
    veiled_response_t *out_resp
);
veiled_error_t veiled_create_guild_command(
    veiled_client_t *client,
    const char *application_id,
    const char *guild_id,
    const char *json_body,
    veiled_response_t *out_resp
);
veiled_error_t veiled_get_guild_command_permissions(
    veiled_client_t *client,
    const char *application_id,
    const char *guild_id,
    veiled_response_t *out_resp
);
veiled_error_t veiled_get_command_permissions(
    veiled_client_t *client,
    const char *application_id,
    const char *guild_id,
    const char *command_id,
    veiled_response_t *out_resp
);
veiled_error_t veiled_edit_command_permissions(
    veiled_client_t *client,
    const char *application_id,
    const char *guild_id,
    const char *command_id,
    const char *json_body,
    veiled_response_t *out_resp
);

veiled_error_t veiled_get_guild_member(
    veiled_client_t *client,
    const char *guild_id,
    const char *user_id,
    veiled_response_t *out_resp
);
veiled_error_t veiled_add_guild_member(
    veiled_client_t *client,
    const char *guild_id,
    const char *user_id,
    const char *json_body,
    veiled_response_t *out_resp
);
veiled_error_t veiled_modify_guild_member(
    veiled_client_t *client,
    const char *guild_id,
    const char *user_id,
    const char *json_body,
    const char *audit_log_reason,
    veiled_response_t *out_resp
);
veiled_error_t veiled_modify_guild_member_flags(
    veiled_client_t *client,
    const char *guild_id,
    const char *user_id,
    uint64_t flags,
    const char *audit_log_reason,
    veiled_response_t *out_resp
);
veiled_error_t veiled_remove_guild_member(
    veiled_client_t *client,
    const char *guild_id,
    const char *user_id,
    const char *audit_log_reason,
    veiled_response_t *out_resp
);
veiled_error_t veiled_bulk_guild_ban(
    veiled_client_t *client,
    const char *guild_id,
    const char *json_body,
    const char *audit_log_reason,
    veiled_response_t *out_resp
);
veiled_error_t veiled_get_guild_prune_count(
    veiled_client_t *client,
    const char *guild_id,
    int days,
    veiled_response_t *out_resp
);
veiled_error_t veiled_begin_guild_prune(
    veiled_client_t *client,
    const char *guild_id,
    const char *json_body,
    const char *audit_log_reason,
    veiled_response_t *out_resp
);

veiled_error_t veiled_list_guild_soundboard_sounds(
    veiled_client_t *client,
    const char *guild_id,
    veiled_response_t *out_resp
);
veiled_error_t veiled_get_guild_soundboard_sound(
    veiled_client_t *client,
    const char *guild_id,
    const char *sound_id,
    veiled_response_t *out_resp
);
veiled_error_t veiled_create_guild_soundboard_sound(
    veiled_client_t *client,
    const char *guild_id,
    const char *json_body,
    const char *audit_log_reason,
    veiled_response_t *out_resp
);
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
);
veiled_error_t veiled_modify_guild_soundboard_sound(
    veiled_client_t *client,
    const char *guild_id,
    const char *sound_id,
    const char *json_body,
    const char *audit_log_reason,
    veiled_response_t *out_resp
);
veiled_error_t veiled_delete_guild_soundboard_sound(
    veiled_client_t *client,
    const char *guild_id,
    const char *sound_id,
    const char *audit_log_reason,
    veiled_response_t *out_resp
);
veiled_error_t veiled_send_soundboard_sound(
    veiled_client_t *client,
    const char *channel_id,
    const char *json_body,
    veiled_response_t *out_resp
);

veiled_error_t veiled_list_automod_rules(
    veiled_client_t *client,
    const char *guild_id,
    veiled_response_t *out_resp
);
veiled_error_t veiled_get_automod_rule(
    veiled_client_t *client,
    const char *guild_id,
    const char *rule_id,
    veiled_response_t *out_resp
);
veiled_error_t veiled_create_automod_rule(
    veiled_client_t *client,
    const char *guild_id,
    const char *json_body,
    const char *audit_log_reason,
    veiled_response_t *out_resp
);
veiled_error_t veiled_modify_automod_rule(
    veiled_client_t *client,
    const char *guild_id,
    const char *rule_id,
    const char *json_body,
    const char *audit_log_reason,
    veiled_response_t *out_resp
);
veiled_error_t veiled_delete_automod_rule(
    veiled_client_t *client,
    const char *guild_id,
    const char *rule_id,
    const char *audit_log_reason,
    veiled_response_t *out_resp
);

veiled_error_t veiled_get_guild_audit_log(
    veiled_client_t *client,
    const char *guild_id,
    const char *query_params,
    veiled_response_t *out_resp
);

veiled_error_t veiled_create_stage_instance(
    veiled_client_t *client,
    const char *json_body,
    const char *audit_log_reason,
    veiled_response_t *out_resp
);
veiled_error_t veiled_get_stage_instance(
    veiled_client_t *client,
    const char *channel_id,
    veiled_response_t *out_resp
);
veiled_error_t veiled_modify_stage_instance(
    veiled_client_t *client,
    const char *channel_id,
    const char *json_body,
    const char *audit_log_reason,
    veiled_response_t *out_resp
);
veiled_error_t veiled_delete_stage_instance(
    veiled_client_t *client,
    const char *channel_id,
    const char *audit_log_reason,
    veiled_response_t *out_resp
);

veiled_error_t veiled_create_webhook(
    veiled_client_t *client,
    const char *channel_id,
    const char *json_body,
    const char *audit_log_reason,
    veiled_response_t *out_resp
);
veiled_error_t veiled_get_channel_webhooks(
    veiled_client_t *client,
    const char *channel_id,
    veiled_response_t *out_resp
);
veiled_error_t veiled_get_guild_webhooks(
    veiled_client_t *client,
    const char *guild_id,
    veiled_response_t *out_resp
);
veiled_error_t veiled_get_webhook(
    veiled_client_t *client,
    const char *webhook_id,
    veiled_response_t *out_resp
);
veiled_error_t veiled_modify_webhook(
    veiled_client_t *client,
    const char *webhook_id,
    const char *json_body,
    const char *audit_log_reason,
    veiled_response_t *out_resp
);
veiled_error_t veiled_delete_webhook(
    veiled_client_t *client,
    const char *webhook_id,
    const char *audit_log_reason,
    veiled_response_t *out_resp
);
veiled_error_t veiled_execute_webhook(
    veiled_client_t *client,
    const char *webhook_id,
    const char *webhook_token,
    bool wait,
    const char *json_body,
    veiled_response_t *out_resp
);

veiled_error_t veiled_get_role_connection_metadata(
    veiled_client_t *client,
    const char *application_id,
    veiled_response_t *out_resp
);
veiled_error_t veiled_update_role_connection_metadata(
    veiled_client_t *client,
    const char *application_id,
    const char *json_body,
    veiled_response_t *out_resp
);

veiled_error_t veiled_list_entitlements(
    veiled_client_t *client,
    const char *application_id,
    veiled_response_t *out_resp
);
veiled_error_t veiled_create_test_entitlement(
    veiled_client_t *client,
    const char *application_id,
    const char *json_body,
    veiled_response_t *out_resp
);
veiled_error_t veiled_delete_test_entitlement(
    veiled_client_t *client,
    const char *application_id,
    const char *entitlement_id,
    veiled_response_t *out_resp
);

typedef enum veiled_ws_opcode {
    VEILED_WS_OP_CONTINUATION = 0x0,
    VEILED_WS_OP_TEXT = 0x1,
    VEILED_WS_OP_BINARY = 0x2,
    VEILED_WS_OP_CLOSE = 0x8,
    VEILED_WS_OP_PING = 0x9,
    VEILED_WS_OP_PONG = 0xA
} veiled_ws_opcode_t;

typedef struct veiled_ws veiled_ws_t;

veiled_error_t veiled_ws_connect(const char *url, veiled_ws_t **out_ws);
veiled_error_t veiled_ws_send_text(veiled_ws_t *ws, const char *text, size_t len);
veiled_error_t veiled_ws_recv(
    veiled_ws_t *ws,
    veiled_ws_opcode_t *out_opcode,
    uint8_t **out_payload,
    size_t *out_len
);
void veiled_ws_close(veiled_ws_t *ws);

#ifdef __cplusplus
}
#endif

#endif
