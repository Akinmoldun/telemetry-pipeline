# Protocol

## Envelope (version 1)

```json
{
  "version": 1,
  "event_id": "uuid",
  "device_id": "uuid",
  "key_id": "default",
  "seq": 42,
  "recorded_at": "2026-12-31T10:00:00Z",
  "type": "gps.fix",
  "payload": { "lat": 0.0, "lon": 0.0 }
}
```

Field order in the signed bytes: version, event_id, device_id, key_id, seq, recorded_at, type, payload. Compact JSON, no spaces. `recorded_at` is RFC3339. `payload` is embedded verbatim.

## Canonical bytes

`"telemetry-envelope-v1" || 0x00 || compact JSON (fixed field order)`

## Signing

Ed25519 over the canonical bytes. Signature is 64 raw bytes, hex-encoded (128 hex chars).

The device generates its own key pair. `init-device` stores the private key in the local agent database and prints `device_id`, `key_id`, and `public_key` (hex). Register the public key with:

```
POST /v1/admin/devices
Authorization: Bearer <OPERATOR_TOKEN>

{
  "device_id": "<uuid>",
  "key_id": "default",
  "public_key": "<hex>"
}
```

The server never creates or returns a private key. Adding an existing `key_id` for a device returns `409 key_exists` and does not overwrite the stored key.

## Ingest request

```
POST /v1/ingest
Content-Type: application/json

{
  "device_id": "<uuid>",
  "events": [
    {
      "key_id": "default",
      "envelope": "<base64 of the exact canonical signed bytes>",
      "signature": "<128 hex chars>"
    }
  ]
}
```

The server base64-decodes `envelope`, looks up the device key for `key_id`, verifies `signature` over the exact decoded bytes, and only then parses and validates the envelope. The parsed `device_id` and `key_id` must match the request.

## Ingest response

The server returns one status for each request event, in request order:

```json
{
  "results": [
    { "index": 0, "event_id": "uuid", "status": "accepted" },
    { "index": 1, "event_id": "uuid", "status": "duplicate" },
    { "index": 2, "event_id": "uuid", "status": "rejected", "reason": "bad_signature" }
  ]
}
```

Statuses are `accepted`, `duplicate`, or `rejected`. A rejected event does not block other events in the batch. Rejection reasons include `bad_base64`, `missing_key_id`, `unknown_key`, `key_revoked`, `bad_signature`, `bad_envelope:<reason>`, `device_mismatch`, `key_mismatch`, `seq_conflict`, `stale_seq`, and `db_insert_failed`.

The agent marks an event failed only when the server rejects that specific event. `db_insert_failed` is treated as retryable and stays pending. Request-level errors such as `400`, `401`, `404`, and `429` keep all events pending and make sync exit with an error. On `413` the agent splits the batch and retries. It retries network errors and `5xx` responses with backoff. `outbox` shows pending and failed events, and `requeue` moves failed events back to pending.

Device reads (`GET /v1/events`) are signed over `<request URI>\n<timestamp>`, where the request URI includes the path and query string.

## Sequence rules

- `seq` per device, strictly increasing.
- `event_id` is the primary key; duplicate insert returns `duplicate`.
- Duplicate `seq` with a different `event_id` is rejected with `seq_conflict`.
- Old `seq` is rejected with `stale_seq`.
- A gap in `seq` is accepted and logged.

## Storage and tamper evidence

- `recorded_at` is parsed into a UTC time and stored as `TIMESTAMPTZ`.
- Each event stores the exact signed canonical bytes, the signature, and its chain hash.
- The chain hash covers `prev_hash || envelope_bytes || event_id`.
- Chain verification checks the hash links, every stored column against the signed bytes (including `recorded_at` and `key_id`), and each stored signature against the device public key.
- The server signs the latest chain head for each device and appends it to an anchor log outside PostgreSQL. Anchors are written after each accepted batch and on a timer. Before signing, the server checks that the event at the previous anchor's `server_seq` still exists with the same hash and that the event count up to that point matches the previous anchor's count. If not, it logs an alert and refuses to sign, so a shortened chain cannot cover up deleted events. Verification checks every anchor in the append-only log and compares the chain head with the latest anchor.
