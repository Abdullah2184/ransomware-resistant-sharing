# RRDS Test Organization, Classification, and Execution Guide

RRDS follows a **two-tier test layout**:
1. **Domain-local tests** live directly alongside the Rust crate, service, app,
   or Solidity contract they validate (fast feedback, strict encapsulation,
   and clean crate-boundary enforcement).
2. **Cross-component, security-invariant, acceptance, and shared fixture tests**
   live in this root [`tests/`](.) workspace package (`rrds-tests`), alongside
   the full-stack zero-mock E2E harness in
   [`contracts/scripts/verify-full-stack-e2e.mjs`](../contracts/scripts/verify-full-stack-e2e.mjs).

---

## 1. Test Classification Inventory

### Category A — Offline Rust Unit & Protocol Tests (`155` Tests; No External Infra Required)

Runs cleanly with `cargo test --workspace --all-targets --locked --offline`.
Every test marked `#[ignore]` (`18` total) requires live Docker infrastructure
and fails loudly if prerequisites are missing (zero silent skips).

| Domain / Crate | Location | Count | Exact Scope Covered |
| --- | --- | :---: | --- |
| `domain` | [`crates/domain/src/`](../crates/domain/src/) (`hex.rs`, `ids.rs`, `version.rs`) | `9` | Canonical hex codecs, typed IDs & CIDv1 checks, `VersionGraph` linear history, stale-parent & reused-epoch rejection |
| `crypto` | [`crates/crypto/src/`](../crates/crypto/src/) (`car.rs`, `encryption.rs`, `envelope_set.rs`, `key_wrapping.rs`, `manifest.rs`, `signing.rs`) | `33` | AES-256-GCM 1 MiB chunking, chunk-0 private metadata, RFC 9180 HPKE Base mode + OpenSSL vector + low-order X25519 rejection, canonical manifest & envelope-set codecs (max 1,024), EIP-712 digests, 2-level UnixFS CARv1 codecs & tamper rejection |
| `ports` | [`crates/ports/src/blob_store.rs`](../crates/ports/src/blob_store.rs) | `3` | `RRDSPKG1` framing round-trip/empty/tamper checks, sensitive port `Debug` secret redaction |
| `scanner` | [`crates/scanner/src/lib.rs`](../crates/scanner/src/lib.rs) | `3` | `DisabledScanner` default pre-upload policy, `ScannerMode` (`Disabled`/`Warn`/`Enforce`) verdicts, `HeuristicPostDecryptionScanner` (clean files, EICAR test vector, ELF/PE/Mach-O headers, double extensions, PowerShell/curl-pipe-sh/VBA macros) & `DisabledPostDecryptionScanner` |
| `key_custody` | [`crates/key_custody/src/lib.rs`](../crates/key_custody/src/lib.rs) | `8` | `CustodyStartupPolicy::Production` refusal guard, signing vs encryption key separation, cross-role `KeyId` refusal, EIP-2 recoverable signatures, `WrapContext` binding, zero/reused key material rejection |
| `application` | [`crates/application/src/lib.rs`](../crates/application/src/lib.rs) | `9` | `AuthService` (bounded clock skew, audience/expiry), `UploadService` (create/modify/append-only restore/`PreUploadScanner`/`OrphanedUpload`/archived & oversized rejection), `DownloadService` (pre-unwrap verification + advisory `PostDecryptionScanner`), `ShareService` |
| `ipfs_adapter` | [`crates/ipfs_adapter/src/lib.rs`](../crates/ipfs_adapter/src/lib.rs) | `17` | Mock-HTTP Kubo/Cluster failover on upload & retrieval, bounded 503 retries, distinct-peer pin quorum polling, redirect refusal, `ensure_replication` without blind repin, `verify_retrievable`, `unpin`, `health_status`, CID mismatch rejection |
| `chain_adapter` | [`crates/chain_adapter/src/`](../crates/chain_adapter/src/) (`lib.rs`, `relayer.rs`) | `21` | Mock-TCP Besu JSON-RPC reads (QBFT committed head, identities, ACLs, historical read, versions, envelopes, log filtering), bounded idempotent retries (non-retrying `eth_sendRawTransaction`), Solidity ABI calldata & canonical RLP Type-2 relayer, gas estimation & nonce resync, `RelayerStartupPolicy::Production` |
| `metadata_store` | [`crates/metadata_store/src/postgres.rs`](../crates/metadata_store/src/postgres.rs) | `2` | `MigrationMode` (`verify` default / unknown rejection), sequential embedded migrations (`0001`–`0007`) |
| `indexer` | [`services/indexer/src/decoder.rs`](../services/indexer/src/decoder.rs) | `6` | ABI event log decoding (file creation, version append, member keys, historical read, `AccessControl` & `TimelockController` governance events, malformed offset / unknown event safety) |
| `gateway` | [`services/gateway/src/`](../services/gateway/src/) (`auth.rs`, `config.rs`, `routes/tests.rs`) | `21` | Challenge EIP-712 digest & low-`s` recovery (`4`), config env diagnostics & `RRDS_ENV=production` guards (`2`), real-HTTP Axum router suites (`15`): auth, multi-budget rate limiting (`src:*`, `member:*`, `org:*`, `invalid_sig_src:*`), session revocation, read/write/blob/restore/folder/reconcile routes, pre-confirm pending tx persistence, `OrphanBlobCleaner` |
| `cli` | [`apps/cli/src/main.rs`](../apps/cli/src/main.rs) | `11` | End-to-end local HTTP client suite, argument/flag validation, bounded regular-file reader, `0600` atomic writer, non-loopback HTTPS enforcement, redirect refusal, `RRDS_ENV=production` & `RRDS_POST_DECRYPT_SCANNER` guards |

### Category B — Central Cross-Component, Security, Acceptance & Fixture Tests (`tests/`, `12` Offline + `1` Live)

| Path | Classification | Count | Exact Scope Covered |
| --- | --- | :---: | --- |
| [`tests/fixtures/eip712-v1.json`](fixtures/eip712-v1.json) | Cross-language golden fixture | — | Deterministic EIP-712 digests verified identically by Rust (`crypto`/`gateway`), Solidity (`RrdsEip712.sol`), and TypeScript (`contracts/test/Eip712.ts`) |
| [`tests/fixtures/hpke-rfc9180-v1.json`](fixtures/hpke-rfc9180-v1.json) | Cryptographic golden fixture | — | Official RFC 9180 Base-mode + OpenSSL->Rust HPKE cross-implementation vectors |
| [`tests/end_to_end/acceptance.rs`](end_to_end/acceptance.rs) | Offline acceptance suite | `3` | Multi-chunk ransomware containment & append-only recovery, concurrent stale-head rejection & orphan CID reporting, Read revocation + historical grant invalidation + key rotation without re-encryption |
| [`tests/security/invariants.rs`](security/invariants.rs) | Security invariant suite | `6` | Ciphertext/chunk-swap/context-transplant fail-closed, HPKE wrong-recipient/context substitution, EIP-712 cross-contract/cross-chain domain separation, production custody & relayer startup policies, plaintext frame rejection & default disabled pre-upload scanner, 11-scenario custody/encryption/envelope negative matrix |
| [`tests/integration/cross_component.rs`](integration/cross_component.rs) | Cross-component integration | `3` offline + `1` live (`#[ignore]`) | Signed Type-2 relayer pipeline, scanner + Kubo failover + relayer commit, JSON Schema & cross-language crypto fixture contracts, plus `#[ignore]` live 2-peer IPFS/Cluster `UploadService -> DownloadService -> ShareService -> DownloadService` test |

### Category C — Smart Contracts, Audited Safe v1.4.1 & Gas-Bound Tests (`contracts/`, `37` Tests)

| Path | Runner | Count | Scope Covered |
| --- | --- | :---: | --- |
| [`contracts/contracts/*.t.sol`](../contracts/contracts/) | `pnpm --dir contracts exec hardhat test solidity` | `30` | Foundry-style Solidity unit & invariant tests (`AccessGovernance`, `FileRegistry`, `RrdsTimelockController`, `RrdsCid`, `RrdsEip712`) |
| [`contracts/test/Eip712.ts`](../contracts/test/Eip712.ts) | `pnpm --dir contracts exec hardhat test nodejs` | `5` | Cross-language EIP-712 parity against `tests/fixtures/eip712-v1.json` |
| [`contracts/test/GasBounds.ts`](../contracts/test/GasBounds.ts) | `pnpm --dir contracts exec hardhat test nodejs` | `1` | Enforces `TECHNICAL_SPECIFICATION.md` §7.9 gas ceilings (`createFile < 900k`, `appendVersion < 750k`, `updateEnvelopeSet < 250k`, `setFilePermission < 150k`) |
| [`contracts/test/SafeGovernance.ts`](../contracts/test/SafeGovernance.ts) | `pnpm --dir contracts exec hardhat test nodejs` | `1` | Real `@safe-global/safe-contracts@1.4.1` `2-of-3` threshold Safe `execTransaction`, `GS020`/`GS026` negative tests, 24h timelock, relayed `updateEnvelopeSet`, emergency suspend + reinstate, nested folders |

### Category D — Live Infrastructure Rust Integration Tests (`18` `#[ignore]` Tests)

> **Database Safety Rule:** Always target a dedicated test database such as
> `rrfs_indexer_test` — never run integration tests against `rrfs_dev`, and
> never run `docker compose down -v`.

| Crate & Test File | Count | Required Live Infrastructure | What Is Verified |
| --- | :---: | --- | --- |
| [`crates/metadata_store/tests/postgres_connection.rs`](../crates/metadata_store/tests/postgres_connection.rs) | `2` | PostgreSQL `18.6` | Migrations `0001`–`0007`, triggers, and real least-privilege RBAC (`rrfs_migrator`, `rrfs_indexer`, `rrfs_gateway`, optional `rrfs_audit_reader`) |
| [`crates/ipfs_adapter/tests/cluster_integration.rs`](../crates/ipfs_adapter/tests/cluster_integration.rs) | `1` | Live 2-peer Kubo + IPFS Cluster | Bidirectional upload/retrieve, 2-peer pin quorum, CARv1 verification, auth `401` & tamper checks |
| [`crates/chain_adapter/tests/besu_live_integration.rs`](../crates/chain_adapter/tests/besu_live_integration.rs) | `1` | Live 5-node Besu QBFT | Finalized block reads, revert vs pruned-state classification, contract logs |
| [`services/indexer/src/main.rs`](../services/indexer/src/main.rs) | `5` | PostgreSQL `18.6` (`4`) + live Besu QBFT (`1`) | Idempotent event replay, decode rollback, identity/key projections, revocation invalidation + `--reindex-from-chain`, live Besu governance/timelock indexing |
| [`services/gateway/src/store.rs`](../services/gateway/src/store.rs) | `4` | PostgreSQL `18.6` | Transactional auth/audit, 8-way concurrency, projections & self-audited queries, relayed-tx & orphan-blob lifecycle |
| [`services/gateway/src/routes/tests.rs`](../services/gateway/src/routes/tests.rs) | `4` | PostgreSQL `18.6`, live Besu QBFT, live 2-peer IPFS Cluster | Live Postgres HTTP router, live Besu HTTP router, zero-mock Postgres+Besu+IPFS login challenge & `429` rate-limiting, live `cli`->`gateway`->2-peer Cluster E2E + live `OrphanBlobCleaner` unpin |
| [`tests/integration/cross_component.rs`](integration/cross_component.rs) | `1` | Live 2-peer Kubo + IPFS Cluster | Cross-component `application` + `ipfs_adapter` live dual-node workflow |

### Category E — Zero-Mock Full-Stack Live E2E & Infrastructure Verifiers

| Script | Scope Covered |
| --- | --- |
| [`contracts/scripts/verify-full-stack-e2e.mjs`](../contracts/scripts/verify-full-stack-e2e.mjs) | Spawns real `cli`, real `gateway` (`rrfs_gateway`), real `indexer` (`rrfs_indexer`) against live 4-validator Besu QBFT + `2-of-3` Safe v1.4.1 + live 2-peer Kubo/Cluster + PostgreSQL `18.6` (`10` stages: good + bad cases, login challenge replay + `429` rate limits, `1.15 MiB` multi-chunk upload & ciphertext opacity, post-decryption EICAR scanner flagging without blocking open, historical fail-closed + append-only V3 restore, decoupled envelope sharing + Safe ACL grant/revoke, unbroken Keccak-256 audit chain, `--rebuild-projections`) |
| [`infra/ipfs-cluster/verify.sh`](../infra/ipfs-cluster/verify.sh) | Verifies 2 distinct Kubo/Cluster peers & 2-replica pin quorum under RRDS UnixFS profile |
| [`infra/besu-qbft/verify.sh`](../infra/besu-qbft/verify.sh) | Verifies Besu `chainId=1337`, `rpcPeerCount=4`, `validatorCount=4`, advancing QBFT committed block |

---

## 2. Quick Execution Matrix (CI vs. Local)

| Suite | Command | Runs in GitHub CI? |
| --- | --- | --- |
| Rust fmt + Clippy + offline tests (`155`) | `cargo fmt --all -- --check && cargo clippy --workspace --all-targets --locked --offline -- -D warnings && cargo test --workspace --all-targets --locked --offline` | Yes |
| Solidity + Hardhat Safe & gas tests (`37`) | `pnpm --dir contracts exec hardhat test` | Yes |
| Live PostgreSQL RBAC, indexer & gateway tests (`11`) | `set -a && . ./.env && set +a && DATABASE_URL="${DATABASE_URL%/*}/rrfs_indexer_test" DATABASE_GATEWAY_URL="postgres://rrfs_gateway:${RRFS_GATEWAY_PASSWORD}@127.0.0.1:5432/rrfs_indexer_test" DATABASE_INDEXER_URL="postgres://rrfs_indexer:${RRFS_INDEXER_PASSWORD}@127.0.0.1:5432/rrfs_indexer_test" cargo test -p metadata-store -p indexer -p gateway --locked --offline -- --ignored --skip live_besu --skip live_dual_node_ipfs_cluster --test-threads=1` | Yes (with CI ephemeral Postgres `18.6`) |
| All live Rust integration tests (`18`: Postgres + Besu + IPFS) | `set -a && . ./.env && set +a && DATABASE_URL="${DATABASE_URL%/*}/rrfs_indexer_test" DATABASE_GATEWAY_URL="postgres://rrfs_gateway:${RRFS_GATEWAY_PASSWORD}@127.0.0.1:5432/rrfs_indexer_test" DATABASE_INDEXER_URL="postgres://rrfs_indexer:${RRFS_INDEXER_PASSWORD}@127.0.0.1:5432/rrfs_indexer_test" CONTRACT_TIMELOCK_ADDRESS=0x5a51c4bd51709838764c185b490221855e37e64d CONTRACT_ACCESS_GOVERNANCE_ADDRESS=0x04ec7bde5732ca6c5e04709641c53a564e1c5472 CONTRACT_FILE_REGISTRY_ADDRESS=0xeae1730d50eb47b7573c682afa2ee4995ba1968d cargo test -p metadata-store -p chain-adapter -p ipfs-adapter -p indexer -p gateway -p rrds-tests --locked --offline -- --ignored --test-threads=1` | Local live stack (requires local persistent Besu + IPFS) |
| Zero-mock 10-stage full-stack live E2E | `node contracts/scripts/verify-full-stack-e2e.mjs` | Local live stack |
