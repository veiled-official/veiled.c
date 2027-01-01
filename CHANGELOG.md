# Changelog

All notable changes to `veiled.c` (`libveiled`) will be documented in this file.

## [0.1.0] - 2026-12-31

### Added
- Initial C11 `libveiled` library with CMake build and `pkg-config` (`veiled.pc`) support.
- Full Bot REST API v10 client (`veiled/veiled.h`) powered by `libcurl`, with automatic `429 Retry-After` header and JSON fallback retries and RFC 3986 percent-encoded `X-Audit-Log-Reason` support.
- Convenience wrappers for users (`@me`), guilds, channels, messages CRUD, polls, application commands & permissions v2, members (`guilds.join`, `flags`, bulk-ban, prune), soundboard CRUD + float volume + send, AutoMod CRUD, audit logs, stage instances, webhooks CRUD + execute, role-connections metadata, and test entitlements.
- Gateway v10 persistent `zlib-stream` inflater (`veiled_zlib_inflater_t`), Gateway URL helper, and `IDENTIFY` / `HEARTBEAT` / `RESUME` / `VOICE_STATE_UPDATE` payload builders (`veiled/gateway.h`).
- OpenSSL EVP Ed25519 interaction signature verification (`veiled/ed25519.h`).
- Zero-code-change `Concord` compatibility helper (`veiled/compat_concord.h`).
- Reference bot executable (`examples/reference-bot/main.c`) and automated CTest suite (`tests/test_veiled.c`) verified under `-Wall -Wextra -Werror` and ASan/UBSan.
