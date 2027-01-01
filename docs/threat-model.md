# Threat model

## Protects against
- Tampered events in transit: the signature covers the whole envelope. The server verifies the exact base64-decoded bytes before parsing them.
- Replayed batches: `event_id` primary key plus per-device sequence checks.
- Fake devices: unknown device or key is rejected. Device private keys are generated on the device and never sent to the server.
- Database column edits: chain verification checks every stored column against the signed bytes, including `recorded_at` and `key_id`, and verifies the stored signature with the device public key.
- Deleted events: signed chain anchors are written to a file outside the database after each accepted batch and on a timer. Before signing a new anchor, the server checks the event at the previous anchor's `server_seq` and the count up to that point; on a mismatch it logs an alert and refuses to sign, so restart or timer anchoring cannot cover up a deletion. Verification checks every anchor in the append-only log and compares the current chain head/count with the latest anchor.
- Key overwrite: adding an existing `key_id` returns `409 key_exists`; keys are never overwritten.
- Lost data on request-level sync errors: a `401`, `404`, `429`, or other request-level error keeps events pending and exits with an error, so they can be sent after the cause is fixed.
- Oversized input: body and batch limits.
- Misconfiguration: server refuses to start without a database DSN, TLS certificates (unless `DEV_INSECURE=1`), or a working anchor store, and stops if a migration fails.

## Does not protect against
- A compromised device with a valid private key.
- An attacker who can rewrite both the database and the anchor log, or who can read the anchor signing key. Keep the anchor key and anchor log safe and copy the anchor log off the database host.
- Mutual TLS (mTLS): the server uses server-side TLS only without client certificates; device identity is verified at the application layer with Ed25519 signatures.
- Traffic analysis.

## Operator duties
- Protect the anchor signing key (`ANCHOR_KEY_FILE`) and anchor log (`ANCHOR_LOG_FILE`); keep copies outside the database host.
- Rotate/revoke keys.
- Protect TLS certificates.
- Back up the database and the anchor log.
- Set `OPERATOR_TOKEN`.
- Monitor migration and anchor errors in the server log.
