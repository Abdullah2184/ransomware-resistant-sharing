# Project Progress and Remaining Work

**Last verified:** 29 November 2026
**Canonical specification:** [`docs/specifications/TECHNICAL_SPECIFICATION.md`](docs/specifications/TECHNICAL_SPECIFICATION.md) (RRDS-TS-001 v1.0)
**Branch:** `agent/development`

---

## 1. Executive Summary — Current State

All MVP engineering phases (**P0–P7**), **member-signed relayed
envelope updates**, **audited Safe v1.4.1 `2-of-3` threshold governance**,
**PostgreSQL migration `0007` + `rrds-migrate`**, **persistent transaction
reconciliation & safe orphan blob cleanup**, **per-org & concurrent-stream
quotas**, **background storage health monitoring**, **production startup
guards**, **per-role multi-org Compose templates**, and **§17 consortium
operational policies** are implemented and verified:

- **End-to-end Rust stack:** `domain`, `crypto` (1 MiB AES-256-GCM chunks +
  verified RFC 9180 / OpenSSL HPKE vectors + EIP-712 + CARv1 codecs), `ports`
  (`RRDSPKG1` framing, `BlobStore::unpin`/`health_status`, `PreUploadScanner`),
  `scanner` (`DisabledScanner`, disabled by default), `key_custody` (MVP dev
  software custody with `CustodyStartupPolicy::Production` refusal guard),
  `application` (`AuthService`, `UploadService` with `restore_version_from`,
  `DownloadService`, `ShareService`), `ipfs_adapter` (Kubo `0.43.1` + Cluster
  `1.1.6` failover, bounded retries with backoff, `unpin`, `health_status`),
  `chain_adapter` (QBFT pinned reads with bounded retries on idempotent RPCs and
  strictly non-retrying `eth_sendRawTransaction`, EIP-1474 revert vs RPC error
  classification, two-phase `submit_transaction` + `wait_for_confirmation`
  Type-2 zero-gas-price relayer), `metadata_store` (migrations `0001`–`0007` +
  standalone `rrds-migrate` binary +
  [`infra/postgres/init-roles.sql`](infra/postgres/init-roles.sql)), `indexer`
  (full contract, role, and timelock event decoding + `RRDS_ENV=production`
  guards), `gateway` (all auth, read, blob-staging, write-relay with immediate
  pre-confirmation `pending` persistence to `gateway_relayed_transactions`,
  `GET /v1/transactions/{txHash}` fail-closed audited reconciliation,
  `PendingTransactionReconciler`, `file.version_restore` audit, multi-budget
  rate limits `src:*`/`member:*`/`org:*`/`invalid_sig_src:*`, bounded
  concurrent streams, `OrphanBlobCleaner` protecting `pending`-tx blobs,
  `StorageHealthMonitor`, and `RRDS_ENV=production` guards), thin 13-command
  `apps/cli` (with `RRDS_ENV=production` refusal of dev custody & insecure
  HTTP), multi-stage [`Dockerfile`](Dockerfile) (`gateway`, `indexer`,
  `migrate`), and `rrds-tests`.
- **Smart contracts & Audited Safe v1.4.1 (`contracts/`):** `AccessGovernance`
  (member-signed relayed `updateEnvelopeSet`, `17,475` runtime bytes), `FileRegistry`, `RrdsTimelockController`,
  `RrdsCid`, `RrdsEip712`, and `@safe-global/safe-contracts@1.4.1` (`Safe`
  singleton, `SafeProxyFactory`, `CompatibilityFallbackHandler`, `2-of-3`
  `consortiumSafe`, `emergencySafe`, `organizationSafe`) verified by **37
  Hardhat tests** (`30` Solidity, `7` Node.js including `GasBounds.ts` and
  `SafeGovernance.ts`).
- **Live Besu QBFT + IPFS Cluster + PostgreSQL verification:**
  - Initial legacy deployment completed its 24h timelock and passed the full
    live 8-stage `scripts/demo-local.sh` flow (`login` -> `upload` V1 with
    2-peer Cluster pin -> live `indexer` sync -> byte-for-byte `download` ->
    `modify` V2 -> contiguous hash-chained `audit` trail).
  - **Active Safe v1.4.1 (`2-of-3`) deployment (Activated & Verified):**
    Deployed onto local Besu QBFT (`chainId=1337`, blocks `62877`–`62894`);
    24-hour timelock activation batch executed cleanly (`FILE_REGISTRY_ROLE live: true`,
    `demoOrg authority == organizationSafe`, demo member active on-chain).
    Verified with **10/10 zero-mock full-stack live E2E stages**
    ([`contracts/scripts/verify-full-stack-e2e.mjs`](contracts/scripts/verify-full-stack-e2e.mjs))
    and **18/18 live Rust integration tests** (including zero-mock login
    challenge replay & multi-budget `429` rate-limiting tests).
  - **System Overview Slides:** Interactive 14-slide offline HTML presentation
    with custom vector architecture & workflow diagrams in
    [`slides/index.html`](slides/index.html).
- **MVP Key Custody Scope (§17 #1):** The MVP explicitly operates with
  `DevelopmentKeyCustody` (CLI) and `DevelopmentRelayerSigner` (gateway),
  gated behind explicit unsafe-dev flags and refused in `RRDS_ENV=production`.
  Hardware HSM / PKCS#11 adapters remain deferred post-MVP behind the existing
  `KeyCustodyProvider` and `RelayerSigner` traits.

---

## 2. Verifiable Implementation & Test Matrix (29 November 2026)

| Suite / Component | Scope Verified | Exact Verified Result | Command |
| --- | --- | --- | --- |
| **Zero-Mock Full-Stack Live E2E (`cli` -> `gateway` -> `Besu QBFT` + `Safe v1.4.1` + `2-peer IPFS Cluster` + `PostgreSQL 18.6` -> `indexer`)** | Real `target/debug/cli`, `gateway` (`rrfs_gateway`), `indexer` (`rrfs_indexer`), 4-validator Besu QBFT, `2-of-3` Safe v1.4.1 proxies, 2-peer Kubo/Cluster, PostgreSQL `rrfs_indexer_test`: QBFT block sealing, Safe member enrollment + nested folders + EOA rejection, `RRDS_ENV=production` & forged-token rejection, login challenge replay/tamper & multi-budget `429` rate limits (`invalid_sig_src:*` with victim isolation, `member:*`, `src:*`), raw plaintext & `MIN_PIN_REPLICAS=5` rejection, `1.15 MiB` multi-chunk upload & 2-peer pin quorum & Kubo ciphertext opacity, tx reconciliation + Bob `404` isolation, nested folder indexing, byte-for-byte download, corrupted V2 + historical fail-closed + Safe grant + append-only V3 restore, unauthorized share denial + decoupled envelope-update vs. Safe ACL proof + Safe grant + Bob decrypt + Read-only write denial, Safe revocation + V4 forward isolation, unbroken Keccak-256 audit chain + all 10 Besu lifecycle events, `logout`, and `--rebuild-projections` | **10 / 10 stages passed, 0 failed** | `node contracts/scripts/verify-full-stack-e2e.mjs` |
| **Rust workspace (offline)** | All 12 workspace crates + `rrds-tests` (`domain`, `crypto`, `ports`, `scanner`, `key-custody`, `application`, `ipfs-adapter` incl. bounded retries/`unpin`/`health_status`, `chain-adapter` incl. bounded idempotent RPC retries & two-phase relayer, `metadata-store` `0001`–`0007` + `rrds-migrate`, `indexer`, `gateway` incl. pre-confirmation pending tx persistence / startup reconciler / orphan cleaner / nested folder browsing / restore audit / org & stream limits / prod guards, `cli` incl. `RRDS_ENV=production` guards, `rrds-tests`) | **152 passed, 0 failed** (18 live-infra tests explicitly `#[ignore]`) | `cargo test --workspace --all-targets --locked --offline` |
| **All Live Rust Integration Tests (PostgreSQL `18.6` + Besu QBFT + 2-Peer IPFS Cluster)** | `metadata-store` (2: schema `0001`–`0007` + 4-role RBAC), `chain-adapter` (1: live Besu reads/reverts/pruned-state/logs), `ipfs-adapter` (1: dual-node Cluster), `indexer` (5: incl. live Besu governance/timelock indexing), `gateway` (8: incl. zero-mock Postgres+Besu login challenge & rate-limiting `429`, live CLI->Gateway->2-peer Cluster E2E, live Besu HTTP router, live Postgres HTTP router, tx/orphan lifecycle, 8-way concurrency), `rrds-tests` (1: cross-component live dual-node IPFS) | **18 passed, 0 failed** | `cargo test -p metadata-store -p chain-adapter -p ipfs-adapter -p indexer -p gateway -p rrds-tests --locked --offline -- --ignored --test-threads=1` |
| **Solidity, Hardhat & Audited Safe v1.4.1** | `AccessGovernance` (relayed envelope updates), `FileRegistry`, `RrdsTimelockController`, `RrdsCid`, `RrdsEip712`, EIP-712 cross-language vectors, `GasBounds.ts`, and `SafeGovernance.ts` (real `2-of-3` Safe `execTransaction`, `GS020`/`GS026` negative tests, relayed `updateEnvelopeSet`, emergency suspend + timelocked reinstate, Safe-governed nested folder hierarchy + file placement) | **37 passing** (`30` Solidity, `7` Node.js) | `pnpm --dir contracts exec hardhat test` |
| **Static analysis & hygiene** | Clippy `-D warnings`, `cargo fmt --check`, `node --check`, `sh -n scripts/demo-local.sh`, `git diff --check` | **All passed** (0 warnings) | `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` |

---

## 3. MVP Completion Status & Post-MVP Roadmap

1. **MVP Complete & Verified (29 November 2026):**
   - `rrfs_dev` and `rrfs_indexer_test` migrated to `0001`–`0007` via `rrds-migrate run` + `infra/postgres/init-roles.sql`.
   - Audited Safe v1.4.1 (`2-of-3`) + 24-hour `RrdsTimelockController` activation executed on live Besu QBFT (`FILE_REGISTRY_ROLE live: true`).
   - Full-stack zero-mock E2E (10/10), live Rust integration (18/18), offline Rust workspace (152/152), and Hardhat Safe/contract tests (37/37) all passing.
2. **Post-MVP (Explicitly Deferred per §17 #1):**
   - Production hardware-backed PKCS#11 / HSM `KeyCustodyProvider` and `RelayerSigner` adapters when target consortium hardware is selected.
   - Optional endpoint ClamAV / entropy scanner adapter behind `crates/scanner` and desktop GUI over `crates/application`.
