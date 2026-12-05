# Formats the verifier checks

All hashes are SHA-256, written as lowercase hex. "Canonical JSON" means UTF-8 JSON with sorted keys, `,` and `:` separators, no spaces, and non-ASCII characters kept as they are (`ensure_ascii=False`).

## ledger-entry.v1
One line per entry in `entries.jsonl`.

| Field | Required | Form |
|---|---|---|
| `v` | yes | `"ledger-entry.v1"` |
| `seq` | yes | integer from 1, with no gaps and no duplicates |
| `type` | yes | `contract_signed`, `approval`, `payment`, `site_record`, `agent_action`, `custom` |
| `subject_ref` | yes | 32 hex: an opaque id that only your own system can map to a document |
| `digests` | yes | up to 64 keyed document digests, each `k:` + 64 hex |
| `field_names`, `fields_hmac` | together | names of the keyed fields, and their keyed hash |
| `key_id` | when `digests` is non-empty or `fields_hmac` is present | `k_<name>_v<n>` |
| `created_at` | yes | `YYYY-MM-DDTHH:MM:SS.ffffffZ` |
| `actor_ref` | yes | `u_` + 32 hex, `h_` + 64 hex, or `svc:<name>`: pseudonymous, never a name or email |
| `run_id` | for `agent_action` | `run_` + 8–64 of `[A-Za-z0-9_-]` |
| `prev_entry_hash` | yes | the previous entry's `entry_hash`; 64 zeros for seq 1 |
| `entry_hash` | yes | `sha256("sxledger.v1\0" ‖ bytes(prev_entry_hash) ‖ canonical JSON of the entry without entry_hash)` |

**Keyed digests:**
- a document digest is `"k:" + HMAC-SHA256(tenant key, "sxledger.v1/doc\0" ‖ sha256(document bytes))`;
- a field hash is `HMAC-SHA256(tenant key, "sxledger.v1/fields\0" ‖ canonical JSON of {name: value})`.

The tenant key stays with you. Without it, nobody can test a guessed document against the ledger.

## The stream copy and hourly seals
Each entry is also copied to the stream `ledger:<tenant>`. The copy is the entry plus `stream`, `tenant_id` and `inserted_at`.

**Each hour's seal:**
- `record_hash(row)` = sha256 of the canonical row, with empty values dropped (`tenant_id` is always kept).
- The hour's Merkle root is taken over the record hashes in `inserted_at` order. It uses RFC 6962 domain separation: leaf = sha256(0x00 ‖ hash), node = sha256(0x01 ‖ left ‖ right). An odd node is carried up, never duplicated. The empty root is sha256("").
- `seal_hash = sha256("audit-seal.v1|<stream>|<hour>|<count>|<merkle root>|<previous seal_hash>")`. The first seal uses 64 zeros as the previous seal.

## Estate root and the locked copy
- Every stream's seals for an hour are the leaves of that hour's estate root (same Merkle rules).
- The manifest `{"v":"audit-root.v1","hour":…,"estate_root":…,"prev_estate_root":…}` is stored once per hour in a bucket under AWS S3 Object Lock, in COMPLIANCE mode, with at least 400 days' retention.
- Only the **earliest** version counts. A later version or a delete marker is itself a problem.
- The earliest version must have been written after its hour ended and no more than 2 hours after seal time.

## ledger-checkpoint.v1
Delivered to you every hour; keep them somewhere Simbotix cannot reach.

| Field | Form |
|---|---|
| `v` | `"ledger-checkpoint.v1"` |
| `stream` | `ledger:<tenant>` |
| `seq`, `entry_hash` | the last entry sealed in that hour |
| `hour` | `YYYY-MM-DDTHHZ` |
| `seal_hash`, `prev_seal_hash` | that hour's seal and the one before it |
| `seal_path` | the inclusion path of `seal_hash` in the hour's estate root: a list of `["L"|"R", 64 hex]` |
| `sig_b64` (optional) | Ed25519 over the canonical checkpoint without `sig_b64`. Provenance only |

## ledger-export.v1 bundle
```
bundle/manifest.json        {"v": "ledger-export.v1", "stream": "ledger:<tenant>"}
bundle/entries.jsonl        your entries
bundle/stream/<hour>.jsonl  the stream rows for every hour that has rows
bundle/roots/<hour>.json    {"versions": [...]}: the full object-version list of that hour's locked manifest:
                            {"written_at","mode","retain_until","body_b64","sig_b64"} or {"written_at","delete_marker":true}
```
