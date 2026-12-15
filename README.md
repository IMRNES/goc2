# goc2

Self-hosted C2 teamserver implementing the `/api/v1/c2/*` contract consumed by
ARTEX and FORANG's `c2client` package, plus a reference beacon.

- `cmd/goc2-server` — operator API (`Bearer` token) + beacon surface
- `cmd/goc2-beacon` — reference implant reading the `GOC2CFG1` trailer
- `internal/store` — PostgreSQL persistence
- `internal/crypto` — AES-256-GCM / raw encoders and HMAC helpers

## Build

```bash
go build ./cmd/goc2-server
go build ./cmd/goc2-beacon
```

## Run

```bash
GOC2_DSN='postgres://goc2:pass@127.0.0.1:5432/goc2?sslmode=disable' \
GOC2_TOKEN='<operator-token>' \
GOC2_LISTEN='0.0.0.0:18400' \
GOC2_BEACON_DIR='/opt/goc2/beacon' \
./goc2-server
```

The server creates its schema on start. Prebuilt beacons are looked up in
`GOC2_BEACON_DIR` as `beacon-linux-amd64`, `beacon-linux-arm64`,
`beacon-windows-amd64.exe`, `beacon-windows-386.exe`, `beacon-darwin-amd64`
and `beacon-darwin-arm64`.

## Operator API

- `GET/DELETE /api/v1/c2/clients[/{id}]`
- `POST/GET /api/v1/c2/clients/{id}/tasks`
- `PUT /api/v1/c2/clients/{id}/notes`
- `GET/POST/DELETE /api/v1/c2/listeners[/{id}]`
- `POST /api/v1/c2/generate`
- `GET/POST /api/v1/c2/credentials`
- `GET/POST/DELETE /api/v1/c2/forwarders[/{id}]`
- `GET /api/v1/c2/socks/status`
- `POST /api/v1/c2/clients/{id}/pty/attach`, `GET .../pty/{sid}/stream`,
  `POST .../pty/{sid}/input|resize|close`

## Beacon API

Listeners bind their own TCP port (`http`, or `https` with a self-signed cert):

- `POST /api/v1/c2/e/{listener}/register`
- `POST /api/v1/c2/e/{listener}/beacon/{client_id}`
- `POST /api/v1/c2/e/{listener}/output/{client_id}`
