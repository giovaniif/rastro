# Rastro

Self-hosted diagnostics for iOS, Android, web and backend services. [Connect an app](sdk/README.md) with the browser adapter, Go middleware or event API. Open an incident to replay the sequence of screens, taps, requests and stack frames around a failure. Explore startup, splash and navigation latency by version and platform.

![Overview with synthetic traffic](assets/dashboard.png)

## Run locally

Requires Docker Compose v2 and OpenSSL.

```sh
git clone https://github.com/giovaniif/rastro.git
cd rastro
./configure.sh
docker compose up -d --build
```

Open the [demo](http://localhost:8080/demo) with synthetic data. Sign in to the [private dashboard](http://localhost:8080/) with user `admin` and the generated `RASTRO_READ_TOKEN` from `.env`. The interface is in Brazilian Portuguese.

The default deployment binds to localhost. PostgreSQL listens on a private Unix socket. Back up the database and store the encryption key separately. Losing the key makes the events unreadable. Do not overwrite `.env` when upgrading.

## Feature flags

Open the [rollout demo](http://localhost:8080/demo/flags) or [manage flags](http://localhost:8080/flags) using Basic auth with user `admin` and `RASTRO_ADMIN_TOKEN`. Existing installations can add a new random 32-byte hex token to their private .env and recreate the service. Management is disabled when that token is absent. Keep it separate from both telemetry credentials.

[Connect your groups and user properties](sdk/README.md#feature-flags). Evaluate flags locally on the backend and return only the results to clients.

## Collect a trace

Send batches from your authenticated backend. Keep both tokens out of mobile apps. Replace the timestamp with the event time in milliseconds.

```sh
. ./.env
curl -i http://127.0.0.1:8080/v1/batches \
  -H "Authorization: Bearer $RASTRO_WRITE_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"session":"00d04dc0-11f6-4ba6-9cbe-87a91e56f8d2","platform":"ios","version":"1.2.0","events":[{"kind":"network","route":"/feed","status":500,"durationMs":315,"at":'$(date +%s)'000,"requestId":"823be02b-7d07-47ff-8207-d7fb4f6ba04a"}]}'
```

A successful upload returns HTTP 204. Use the same session UUID throughout a launch. Reuse the request UUID on related network, server and error events. Send recovered crashes under the previous session. Identical batches are deduplicated.

![Request and related events](assets/session.png)

- Event kinds include `startup`, `splash`, `navigation`, `screen`, `tap`, `network`, `server`, `error`, `crash` and `log`.
- Additional fields include `action`, `screen`, `error` (exception class) and `frames` (up to 24 symbols). Use stable identifiers and route templates. Never send user text, credentials, query parameters or raw request bodies.
- Replay reconstructs the event sequence. It contains no screenshots, video or audio. The mobile instrumentation is supplied by the integrating app.
- Limits are 40 events per batch, 64 KiB per request, 32 MiB per rolling day and seven days of storage. The dashboard reads up to 6,000 recent batches or 16 MiB and calculates percentiles locally.
- For remote access, terminate TLS at a trusted reverse proxy, limit request rates there and restrict dashboard access. The API distinguishes read and write credentials. This deployment serves one project.

## Develop

Run `go test -race ./...` with Go 1.27.5 or newer. Set `RASTRO_TEST_URL` only for a disposable, empty PostgreSQL database. The integration test intentionally corrupts a test row. Run `RASTRO_DEMO_ONLY=1 go run .` to preview the dashboard without a database.

MIT license. Manrope is distributed under the [SIL Open Font License](assets/OFL.txt).
