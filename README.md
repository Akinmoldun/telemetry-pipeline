# telemetry-pipeline

Signed, loss-free telemetry ingest for unreliable networks.

## Why this project exists

Devices on bad links produce telemetry when the network is down. Losing that data is often not acceptable, and neither is accepting forged or quietly edited records later.

EdgeSync ([Akinmoldun/EdgeSync](https://github.com/Akinmoldun/EdgeSync)) explored offline-first sync for denied, disrupted, intermittent, and limited (DDIL) networks. This project takes the telemetry ingest path from that line of work and builds it as a small, testable Go system:

- The agent records and signs events into a durable SQLite outbox, then syncs when a link is available.
- The server verifies the exact signed bytes, stores events in PostgreSQL in one transaction per batch, and keeps a tamper-evident hash chain.
- The server also signs chain heads into an anchor file outside the database, so deleted events are caught.
- Chaos and load tests are scripted and reproducible, and CI builds/tests both modules, including PostgreSQL integration tests.

Related project: [EdgeSync](https://github.com/Akinmoldun/EdgeSync) — offline-first sync engine for DDIL networks.

## What it does

The edge agent records events, signs them, writes them to a durable outbox, and syncs when the link is available. The ingest server verifies each signature over the exact received bytes, stores accepted events in PostgreSQL in one transaction per batch, and hash-chains them for tamper evidence.

```mermaid
flowchart LR
  subgraph Edge["Edge device"]
    R[record event] --> S[sign envelope<br/>Ed25519]
    S --> O[(SQLite outbox)]
  end
  O -->|"HTTPS POST /v1/ingest<br/>base64 signed bytes + signature"| I[Ingest server]
  I --> V{verify exact bytes<br/>then parse}
  V -->|accepted| P[(PostgreSQL<br/>events + hash chain<br/>+ signatures)]
  V -->|rejected / duplicate| A[per-event results]
  P --> H[sign latest chain head]
  H --> F[(Anchor log file<br/>outside database)]
  OP[operator verify-chain] --> P
  OP --> F
```

```mermaid
sequenceDiagram
  participant Agent as Edge agent
  participant Server as Ingest server
  participant DB as PostgreSQL
  participant Anchor as Anchor log (outside DB)
  Agent->>Server: POST /v1/ingest {device_id, events:[{key_id, envelope(base64), signature}]}
  loop each event in the batch
    Server->>Server: verify signature over exact bytes, then parse and validate
  end
  Server->>DB: one transaction, one status per event
  Server->>Anchor: sign new chain head
  Server-->>Agent: results[] (accepted / duplicate / rejected)
  Note over Agent: accepted and duplicate are done.<br/>rejected is permanent and is not retried.
```

## How to run

1. Start PostgreSQL (or use your own):

   ```sh
   POSTGRES_PASSWORD=postgres docker compose -f docker/docker-compose.yml up -d
   ```

2. Create a device on the agent. It stores the private key locally and prints `device_id`, `key_id`, and `public_key`:

   ```sh
   cd agent
   go run ./cmd/agent init-device --db agent.db
   ```

3. Start the server. It runs migrations on startup and stops if a migration fails. Anchor files default to `anchor.key` and `anchors.jsonl` in the working directory.

   ```sh
   cd server
   DATABASE_URL='postgres://postgres:postgres@localhost:5432/telemetry?sslmode=disable' \
   DEV_INSECURE=1 OPERATOR_TOKEN=change-me go run ./cmd/ingest
   ```

4. Register the agent public key. The server accepts the public key and never creates or returns a private key:

   ```sh
   cd server
   go run ./cmd/admin -cmd register-device \
     -server http://localhost:8080 -token change-me \
     -device <device_id> -key default -pubkey <public_key>
   ```

5. Record and sync:

   ```sh
   cd agent
   go run ./cmd/agent record --db agent.db --type gps.fix --payload '{"lat":1.0}'
   go run ./cmd/agent sync --db agent.db --server http://localhost:8080
   ```

6. Verify the chain and its external anchor:

   ```sh
   cd server
   go run ./cmd/admin -cmd verify-chain \
     -server http://localhost:8080 -token change-me -device <device_id>
   ```

For TLS, set `TLS_CERT` and `TLS_KEY` and leave `DEV_INSECURE` unset. The server fails closed if TLS is not configured.

## Protocol

See [docs/protocol.md](docs/protocol.md).

Key points:
- The agent sends each event's signed canonical envelope bytes as base64, plus the signature.
- The server verifies those exact bytes before parsing them, then checks that the parsed fields match the request.
- `recorded_at` is read into a `time.Time` and stored as `TIMESTAMPTZ`.
- The ingest response returns one status per event (`accepted`, `duplicate`, or `rejected` with a reason), so one bad event does not block the rest.
- The agent forgets accepted/duplicate events. It marks an event failed only when the server rejects that specific event (`db_insert_failed` is retried). Request-level errors such as `401`, `404`, and `429` keep events pending and exit with an error; `413` splits the batch and retries.
- `outbox` shows pending and failed events. `requeue` moves failed events back to pending.

## Security model

See [docs/threat-model.md](docs/threat-model.md).

- Device private keys are generated on the device. The server only accepts public keys and never returns a private key.
- Each event's signature is stored. Chain verification checks every stored column against the signed bytes (including `recorded_at` and `key_id`) and verifies the stored signature.
- The server signs the latest chain head for each device and writes it to an anchor log outside the database. This runs after each accepted batch and on a timer, so deleted events are caught. Before signing, the server checks the previous anchor against the database and refuses to sign a shorter or changed chain. Verification checks every anchor in the append-only log.
- Adding a key with an existing `key_id` returns `409 key_exists` and never overwrites the stored key.
- TLS and configuration fail closed.

Anchor settings:

| Variable | Default | Purpose |
| --- | --- | --- |
| `ANCHOR_KEY_FILE` | `anchor.key` | Ed25519 key used to sign chain-head anchors |
| `ANCHOR_LOG_FILE` | `anchors.jsonl` | Append-only anchor log outside the database |
| `ANCHOR_INTERVAL` | `30s` | Periodic anchor interval |

## Design decisions

- At-least-once delivery with an idempotent server.
- One PostgreSQL transaction per batch; bad events get a per-event status instead of failing the batch.
- Per-device `seq` in addition to event IDs.
- Fail closed on TLS, database, migration, and anchor errors.
- External signed anchors for deletion detection.

## Tests and CI

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs `go build ./...` and `go test ./...` for both `agent` and `server`, and runs `go test -tags=integration ./...` for the server against PostgreSQL.

Local commands:

```sh
cd agent && go build ./... && go test ./...
cd server && go build ./... && go test ./...
cd server && DATABASE_URL='postgres://postgres@127.0.0.1:5432/postgres?sslmode=disable' go test -tags=integration ./...
```

## Chaos test results

`scripts/chaos_test.sh` starts a temporary PostgreSQL cluster if `DATABASE_URL` is not set, builds both binaries, and runs this sequence:

- Record 3 events and try to sync before the device is registered. Check that sync fails and all 3 events stay pending and not failed.
- Register the public key and sync the 3 events.
- Record 50 events and sync.
- Stop the server (partition), record 50 more events while it is down.
- Restart the server and sync all pending events.
- Check the server has exactly 103 events for the device.
- Check the outbox has 0 pending and 0 failed events.
- Sync again and check the count stays 103 (no duplicates).
- Run `verify-chain` and check it passes against the external anchor.

Result from the latest run:

```
before register: pending=3 failed=0
server events: 103
pending: 0 failed: 0
after resync: 103
verify-chain: {"ok":true}
CHAOS TEST PASSED
```

Run it with:

```sh
bash scripts/chaos_test.sh
```

## Benchmarks

Load test: 4 devices x 200 events, batch size 50, run with `go run scripts/loadtest.go 4 200 50` against a local server and PostgreSQL 16.

Result from the latest run:

```
devices=4 events=800 accepted=800 rejected=0 elapsed=922.805291ms eps=867
```

## Relationship to EdgeSync

This project builds on ideas from [EdgeSync](https://github.com/Akinmoldun/EdgeSync). It focuses on one path — signed telemetry ingest — and adds stronger guarantees around it: exact signed-byte verification, stored signatures, full column checks during chain verification, external signed anchors for deletion detection, per-event ingest statuses, and keys that are never generated by the server.
