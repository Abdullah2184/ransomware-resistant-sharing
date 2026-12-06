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

### Category A — Offline Rust Unit & Protocol Tests (No External Infra Required)

Runs cleanly with `cargo test --workspace --all-targets --locked --offline`.
Every test marked `#[ignore]` requires live Docker infrastructure and fails
loudly if prerequisites are missing (zero silent skips).

| Domain / Crate | Location | Scope Covered |
| --- | --- | --- |
| `domain` | [`crates/domain/src/`](../crates/domain/src/) | Typed IDs, hex codecs, `VersionGraph` invariants, `DomainError` |
| `crypto` | [`crates/crypto/src/`](../crates/crypto/src/) | AES-256-GCM 1 MiB chunking, chunk-0 private metadata, RFC 9180 HPKE Base mode + low-order X25519 rejection, canonical manifest & envelope-set codecs, EIP-712 digests, CARv1 + 2-level UnixFS codecs |
| `ports` | [`crates/ports/src/`](../crates/ports/src/) | `RRDSPKG1` framing round-trip/tamper checks, `ScannerMode` verdicts, `PostDecryptionScanOutcome` |
| `scanner` | [`crates/scanner/src/lib.rs`](../crates/scanner/src/lib.rs) | `DisabledScanner` pre-upload policy, `HeuristicPostDecryptionScanner` (clean files, EICAR test vector, ELF/PE/Mach-O headers, double extensions, PowerShell/curl-pipe-sh/VBA macros) & `DisabledPostDecryptionScanner` |
| `key_custody` | [`crates/key_custody/src/lib.rs`](../crates/key_custody/src/lib.rs) | `CustodyStartupPolicy::Production` refusal guard, signing vs encryption key separation, EIP-2 low-`s`, version-bound `KeyId`s, `WrapContext` binding |
| `application` | [`crates/application/src/lib.rs`](../crates/application/src/lib.rs) | `AuthService`, `UploadService` (create/modify/append-only restore/`PreUploadScanner`/`OrphanedUpload`), `DownloadService` (pre-unwrap verification + advisory `PostDecryptionScanner`), `ShareService` |
| `ipfs_adapter` | [`crates/ipfs_adapter/src/lib.rs`](../crates/ipfs_adapter/src/lib.rs) | Mock-HTTP Kubo/Cluster failover, bounded retries, pin quorum polling, `ensure_replication`, `unpin`, `health_status`, CARv1 tamper checks |
| `chain_adapter` | [`crates/chain_adapter/src/lib.rs`](../crates/chain_adapter/src/lib.rs) | Mock-TCP Besu JSON-RPC reads, EIP-1474 revert vs RPC error classification, bounded idempotent retries (non-retrying `eth_sendRawTransaction`), RLP Type-2 relayer, `RelayerStartupPolicy` |
| `metadata_store` | [`crates/metadata_store/src/`](../crates/metadata_store/src/) | `MigrationMode` (`verify` default), `PostgresPoolConfig` bounds |
| `indexer` | [`services/indexer/src/main.rs`](../services/indexer/src/main.rs) | Event log decoding (governance, timelock, folder, file, version, ACL, envelope), config & `RRDS_ENV=production` guards |
| `gateway` | [`services/gateway/src/`](../services/gateway/src/) | Real-HTTP Axum router tests (`routes/tests.rs`): auth, rate limiting (`src:*`, `member:*`, `org:*`, `invalid_sig_src:*`), session revocation, read/write/blob/restore/folder/reconcile routes, `OrphanBlobCleaner`, `RRDS_ENV=production` guards |
| `cli` | [`apps/cli/src/main.rs`](../apps/cli/src/main.rs) | End-to-end local HTTP client tests (all 13 commands), CARv1 verifier, `RRDS_ENV=production` & `RRDS_POST_DECRYPT_SCANNER` guards, `0600` atomic writes |

### Category B — Central Cross-Component, Security, Acceptance & Fixture Tests (`tests/`)

| Path | Classification | Scope Covered |
| --- | --- | --- |
| [`tests/fixtures/eip712-v1.json`](fixtures/eip712-v1.json) | Cross-language golden fixture | Deterministic EIP-712 digests verified identically by Rust (`crypto`/`gateway`), Solidity (`RrdsEip712.sol`), and TypeScript (`contracts/test/Eip712.ts`) |
| [`tests/fixtures/hpke-rfc9180-v1.json`](fixtures/hpke-rfc9180-v1.json) | Cryptographic golden fixture | Official RFC 9180 Base-mode + OpenSSL->Rust HPKE cross-implementation vectors |
| [`tests/end_to_end/acceptance.rs`](end_to_end/acceptance.rs) | Offline acceptance suite | Multi-chunk ransomware containment & append-only recovery, stale-head rejection & orphan reporting, Read revocation + historical grant invalidation + key rotation |
| [`tests/security/invariants.rs`](security/invariants.rs) | Security invariant suite | AEAD chunk/AAD tamper, HPKE low-order/context tamper, EIP-712 domain/malleability, custody startup policy, scanner verdicts, JSON Schema contract validation |
| [`tests/integration/cross_component.rs`](integration/cross_component.rs) | Cross-component integration | 6-crate offline pipeline + `#[ignore]` live 2-peer IPFS/Cluster `UploadService -> DownloadService -> ShareService -> DownloadService` test |

### Category C — Smart Contracts, Audited Safe v1.4.1 & Gas-Bound Tests (`contracts/`)

| Path | Runner | Scope Covered |
| --- | --- | --- |
| [`contracts/contracts/*.t.sol`](../contracts/contracts/) | `pnpm --dir contracts exec hardhat test solidity` | `30` Foundry-style Solidity unit & invariant tests (`AccessGovernance`, `FileRegistry`, `RrdsTimelockController`, `RrdsCid`, `RrdsEip712`) |
| [`contracts/test/Eip712.ts`](../contracts/test/Eip712.ts) | `pnpm --dir contracts exec hardhat test nodejs` | Cross-language EIP-712 parity against `tests/fixtures/eip712-v1.json` |
| [`contracts/test/GasBounds.ts`](../contracts/test/GasBounds.ts) | `pnpm --dir contracts exec hardhat test nodejs` | Enforces `TECHNICAL_SPECIFICATION.md` §7.9 gas ceilings (`createFile < 900k`, `appendVersion < 750k`, `updateEnvelopeSet < 250k`, `setFilePermission < 150k`) |
| [`contracts/test/SafeGovernance.ts`](../contracts/test/SafeGovernance.ts) | `pnpm --dir contracts exec hardhat test nodejs` | Real `@safe-global/safe-contracts@1.4.1` `2-of-3` threshold Safe `execTransaction`, `GS020`/`GS026` negative tests, 24h timelock, relayed `updateEnvelopeSet`, emergency suspend + reinstate, nested folders |

### Category D — Live Single-Infrastructure Rust Integration Tests (`-- --ignored`)

> **Database Safety Rule:** Always target a dedicated test database such as
> `rrfs_indexer_test` — never run integration tests against `rrfs_dev`, and
> never run `docker compose down -v`.

| Crate & Test File | Required Live Infrastructure | What Is Verified |
| --- | --- | --- |
| [`crates/metadata_store/tests/postgres_connection.rs`](../crates/metadata_store/tests/postgres_connection.rs) (`2` tests) | PostgreSQL `18.6` | Migrations `0001`–`0007`, triggers, and real 4-role RBAC (`rrfs_migrator`, `rrfs_indexer`, `rrfs_gateway`, `rrfs_audit_reader`) |
| [`crates/ipfs_adapter/tests/cluster_integration.rs`](../crates/ipfs_adapter/tests/cluster_integration.rs) (`1` test) | Live 2-peer Kubo + IPFS Cluster | Bidirectional upload/retrieve, 2-peer pin quorum, CARv1 verification, auth `401` & tamper checks |
| [`crates/chain_adapter/tests/besu_live_integration.rs`](../crates/chain_adapter/tests/besu_live_integration.rs) (`1` test) | Live 5-node Besu QBFT | Finalized block reads, revert vs pruned-state classification, contract logs |
| [`services/indexer/src/main.rs`](../services/indexer/src/main.rs) (`5` ignored tests) | PostgreSQL `18.6` + live Besu QBFT | Idempotent event replay, `--rebuild-projections`, `--reindex-from-chain`, revocation invalidation, live Besu governance/timelock indexing |
| [`services/gateway/src/store.rs`](../services/gateway/src/store.rs) (`4` ignored tests) | PostgreSQL `18.6` | Transactional auth/audit, 8-way concurrency, projections, relayed-tx & orphan-blob lifecycle |
| [`services/gateway/src/routes/tests.rs`](../services/gateway/src/routes/tests.rs) (`4` ignored tests) | PostgreSQL `18.6`, live Besu QBFT, live 2-peer IPFS Cluster | Live Postgres HTTP router, live Besu HTTP router, zero-mock Postgres+Besu+IPFS login challenge & `429` rate-limiting, live `cli`->`gateway`->2-peer Cluster E2E + live `OrphanBlobCleaner` unpin |
| [`tests/integration/cross_component.rs`](integration/cross_component.rs) (`1` ignored test) | Live 2-peer Kubo + IPFS Cluster | Cross-component `application` + `ipfs_adapter` live dual-node workflow |

### Category E — Zero-Mock Full-Stack Live E2E & Infrastructure Verifiers

| Script | Scope Covered |
| --- | --- |
| [`contracts/scripts/verify-full-stack-e2e.mjs`](../contracts/scripts/verify-full-stack-e2e.mjs) | Spawns real `cli`, real `gateway` (`rrfs_gateway`), real `indexer` (`rrfs_indexer`) against live 4-validator Besu QBFT + `2-of-3` Safe v1.4.1 + live 2-peer Kubo/Cluster + PostgreSQL `18.6` (`10` stages: good + bad cases, login challenge replay + `429` rate limits, `1.15 MiB` multi-chunk upload & ciphertext opacity, post-decryption EICAR scanner flagging, historical fail-closed + append-only V3 restore, decoupled envelope sharing + Safe ACL grant/revoke, unbroken Keccak-256 audit chain, `--rebuild-projections`) |
| [`infra/ipfs-cluster/verify.sh`](../infra/ipfs-cluster/verify.sh) | Verifies 2 distinct Kubo/Cluster peers & 2-replica pin quorum under RRDS UnixFS profile |
| [`infra/besu-qbft/verify.sh`](../infra/besu-qbft/verify.sh) | Verifies Besu `chainId=1337`, `rpcPeerCount=4`, `validatorCount=4`, advancing QBFT committed block |

---

## 2. Quick Execution Matrix (CI vs. Local)

| Suite | Command | Runs in GitHub CI? |
| --- | --- | --- |
| Rust fmt + Clippy + offline tests | `cargo fmt --all -- --check && cargo clippy --workspace --all-targets --locked --offline -- -D warnings && cargo test --workspace --all-targets --locked --offline` | Yes |
| Solidity + Hardhat Safe & gas tests | `pnpm --dir contracts exec hardhat test` | Yes |
| Live PostgreSQL RBAC, indexer & gateway tests | `set -a && . ./.env && set +a && DATABASE_URL="${DATABASE_URL%/*}/rrfs_indexer_test" cargo test -p metadata-store -p indexer -p gateway --locked --offline -- --ignored --skip live_besu --skip live_dual_node_ipfs_cluster --test-threads=1` | Yes |
| All live Rust integration tests (Postgres + Besu + IPFS) | `set -a && . ./.env && set +a && DATABASE_URL="${DATABASE_URL%/*}/rrfs_indexer_test" DATABASE_GATEWAY_URL="postgres://rrfs_gateway:${RRFS_GATEWAY_PASSWORD}@127.0.0.1:5432/rrfs_indexer_test" DATABASE_INDEXER_URL="postgres://rrfs_indexer:${RRFS_INDEXER_PASSWORD}@127.0.0.1:5432/rrfs_indexer_test" CONTRACT_TIMELOCK_ADDRESS=0x5a51c4bd51709838764c185b490221855e37e64d CONTRACT_ACCESS_GOVERNANCE_ADDRESS=0x04ec7bde5732ca6c5e04709641c53a564e1c5472 CONTRACT_FILE_REGISTRY_ADDRESS=0xeae1730d50eb47b7573c682afa2ee4995ba1968d cargo test -p metadata-store -p chain-adapter -p ipfs-adapter -p indexer -p gateway -p rrds-tests --locked --offline -- --ignored --test-threads=1` | Local live stack |
| Zero-mock 10-stage full-stack live E2E | `node contracts/scripts/verify-full-stack-e2e.mjs` | Local live stack |
