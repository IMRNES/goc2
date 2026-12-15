# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); this project does not
carry release tags yet, so entries are grouped under `Unreleased`.

## [Unreleased]

### Added

- `goc2-server` (`cmd/goc2-server`, `internal/api`, `internal/store`): a
  self-hosted C2 teamserver implementing the `/api/v1/c2/*` contract consumed by
  ARTEX and FORANG's `c2client` package (Bearer-token operator API).
  - Operator endpoints: clients list/get/delete, task enqueue/list, client
    notes, listeners list/create/delete, payload generate, credentials
    list/create, forwarders list/create/delete, SOCKS status, and PTY
    attach/stream/input/resize/close.
  - Beacon endpoints under `/api/v1/c2/e/{listener}`: `register`,
    `beacon/{client_id}` and `output/{client_id}`.
  - Listeners bind their own TCP port (`http` or self-signed `https`) and are
    resumed on server start; task delivery uses `FOR UPDATE SKIP LOCKED`.
  - Payload generation appends a `GOC2CFG1` trailer
    (`<json><uint32 LE len><magic>`) carrying protocol, callback server,
    listener id, encoder, password, interval and jitter.
  - PostgreSQL persistence (`internal/store`) with tables for listeners,
    clients, tasks, credentials, forwarders and PTY sessions.
  - `internal/crypto`: AES-256-GCM (PBKDF2-SHA256 derived key) for the `aes`
    encoder, base64 for `raw`, and HMAC-SHA256 sign/verify helpers.
- `goc2-beacon` (`cmd/goc2-beacon`): reference implant that reads its
  configuration from the `GOC2CFG1` trailer or `GOC2_CFG_JSON`, registers,
  polls for tasks and executes `exec`, `sleep`, `upload`, `download`, `exit`
  and `pty_attach` / `pty_input` / `pty_resize` / `pty_close`.
- Tests: `internal/crypto` unit tests and PostgreSQL-backed API tests covering
  operator auth, listener lifecycle, payload generation, and the full
  register → poll → output flow.
- `CHANGELOG.md` (this file).

### Fixed

- `goc2-beacon` now reads the `GOC2CFG1` trailer from its 12-byte tail
  (`uint32 len` + 8-byte magic) instead of assuming a 17-byte tail; the API
  trailer assertion was tightened to check the magic explicitly.
