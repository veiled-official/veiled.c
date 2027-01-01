# veiled.c (`libveiled`)

Official portable C11 Bot API v10 library, Gateway v10 `zlib-stream` inflater & payload builders, OpenSSL EVP Ed25519 interaction verifier, and `Concord` endpoint helper for **[Veiled](https://veiled.lol)**.

## Features

- **Clean C11 + Zero Exotic Dependencies** — builds cleanly everywhere with CMake, `libcurl`, `zlib`, and `OpenSSL` (`libcrypto` EVP Ed25519), plus `pkg-config` (`veiled.pc`).
- **Full REST v10 (`veiled_client_t`)** — `veiled_rest_request` plus convenience wrappers for users (`@me`), guilds, channels, messages CRUD, polls, application commands & permissions v2, members (`guilds.join`, `flags`, bulk-ban, prune), soundboard CRUD + float volume + send, AutoMod CRUD, audit logs, stage instances, webhooks CRUD + execute, role-connections metadata, and test entitlements.
- **Automatic `429 Retry-After` Backoff & `X-Audit-Log-Reason`** — automatically honors `Retry-After` headers and JSON `retry_after` fields, and RFC 3986 percent-encodes `X-Audit-Log-Reason`.
- **Gateway v10 (`veiled/gateway.h`)** — persistent `zlib-stream` inflater (`veiled_zlib_inflater_t`), Gateway URL helper, and `IDENTIFY` / `HEARTBEAT` / `RESUME` / `VOICE_STATE_UPDATE` JSON payload builders.
- **Ed25519 Interaction Verification (`veiled/ed25519.h`)** — `veiled_verify_interaction_signature(...)` using OpenSSL EVP Ed25519.
- **`Concord` Endpoint Configuration (`veiled/compat_concord.h`)** — `VEILED_CONCORD_API_BASE`, `VEILED_CONCORD_GATEWAY_URL`, `VEILED_CONCORD_CDN_BASE`, and `veiled_concord_rewrite_url(...)`.

## Build & Test

```bash
cmake -S . -B build -DVEILED_ENABLE_SANITIZERS=ON
cmake --build build -j
ctest --test-dir build --output-on-failure
```

Install with `pkg-config` and CMake `find_package(veiled)` support (use `-DCMAKE_BUILD_TYPE=Release` without `-DVEILED_ENABLE_SANITIZERS=ON` when installing so downstream consumers do not need to link sanitizer runtimes):

```bash
cmake -S . -B build-release -DCMAKE_BUILD_TYPE=Release
cmake --build build-release -j
cmake --install build-release --prefix /usr/local
pkg-config --cflags --libs veiled
```

## Quickstart

```c
#include "veiled/veiled.h"
#include <stdio.h>
#include <stdlib.h>

int main(void) {
    veiled_global_init();

    veiled_client_config_t cfg = {
        .token = getenv("VEILED_TOKEN"),
        .base_url = VEILED_DEFAULT_API_BASE,
        .timeout_ms = 15000,
        .max_retries = 5
    };
    veiled_client_t *client = veiled_client_create(&cfg);

    veiled_response_t resp = {0};
    if (veiled_get_current_user(client, &resp) == VEILED_OK) {
        printf("Authenticated: %s\n", resp.body);
    }
    veiled_response_free(&resp);

    veiled_client_destroy(client);
    veiled_global_cleanup();
    return 0;
}
```

## Reference bot

Build and run the [reference bot](examples/reference-bot/main.c) from the repository root:

```sh
cmake -S . -B build -DVEILED_BUILD_EXAMPLES=ON
cmake --build build --target veiled-reference-bot
export VEILED_TOKEN='<your Veiled bot token>'
./build/veiled-reference-bot
```

The example checks the bot identity and Gateway discovery over REST. Set
`VEILED_CHANNEL_ID` to a test channel only if you want it to send a message.
`VEILED_API_BASE` optionally overrides the REST endpoint. The example also prints
Gateway connection information, with the token omitted. It does not open a
Gateway connection.

The Concord helper below rewrites URLs. Configure the Discord library's
endpoints separately wherever it supports an override.

## Migrating `Concord` Bots

```c
#include "veiled/compat_concord.h"

char url[256];
veiled_concord_rewrite_url(
    "https://discord.com/api/v10/users/@me",
    url,
    sizeof(url)
);
/* -> "https://api.veiled.lol/api/v10/users/@me" */
```

## License

MIT — see [LICENSE](LICENSE).
