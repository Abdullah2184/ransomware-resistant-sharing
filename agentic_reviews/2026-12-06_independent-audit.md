# Independent System & Documentation Engineering Audit — 6 December 2026

- **Audit date:** 6 December 2026
- **Reviewer:** Antigravity (fresh independent verification; zero claims inherited from prior reviews)
- **Repository / Branch:** `ransomware-resistant-sharing` (`agent/development`, base HEAD `f37dd3d` + 6 December 2026 verified working tree)
- **Canonical Specification:** [`docs/specifications/TECHNICAL_SPECIFICATION.md`](../docs/specifications/TECHNICAL_SPECIFICATION.md) (RRDS-TS-001 v1.0)
- **Methodology:** Every architectural claim, security invariant, test count, CLI subcommand, smart contract function, PostgreSQL privilege, and live infrastructure state below was **directly inspected in source files and freshly executed on 6 December 2026**.

---

## 1. Executive Verdict

**Verdict: MVP Verified & Demo-Ready (6 December 2026).**

All core MVP planes—client-side authenticated encryption (`AES-256-GCM` + RFC 9180 HPKE + CARv1), advisory client-side post-decryption malware flagging, least-privilege Rust gateway & indexer (`rrfs_gateway` / `rrfs_indexer` on PostgreSQL `18.6` with migrations `0001`–`0007` and append-only Keccak-256 audit hash chaining), 2-peer private Kubo/IPFS Cluster pin-quorum enforcement, and 4-validator Hyperledger Besu `26.11.0` QBFT with live audited Safe v1.4.1 (`2-of-3`) proxies and 24-hour `RrdsTimelockController`—executed and passed end-to-end with **zero mocks** on 6 December 2026.

Production deployment remains appropriately gated by explicit post-MVP modifications (hardware HSM/PKCS#11 custody & KMS relayer, independent hardware Safe owners, physically separate consortium hosts with `MIN_PIN_REPLICAS >= 3`, PostgreSQL HA + off-host SIEM shipping, and multi-org Cluster unpin governance), all now documented in [`docs/architecture/infrastructure-consensus-and-audit.md`](../docs/architecture/infrastructure-consensus-and-audit.md) §7.

---

## 2. Independently Executed Verification Evidence (6 December 2026)

Every command below was run live on 6 December 2026 with zero skipped assertions:

| # | Verification Suite / Command | Exact Observed Result (6 Dec 2026) | Scope Independently Confirmed |
| --- | --- | --- | --- |
| 1 | `cargo fmt --all -- --check` | **PASS** (exit 0) | Uniform formatting across all 12 workspace crates + `rrds-tests` |
| 2 | `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` | **PASS** (0 warnings) | All libraries, binaries, and tests lint-clean |
| 3 | `cargo test --workspace --all-targets --locked --offline` | **155 passed, 0 failed, 18 ignored** | Offline unit, crypto/HPKE/EIP-712/CARv1 vectors, pre-upload & post-decryption scanner (`HeuristicPostDecryptionScanner`), relayer, Axum HTTP router, CLI, acceptance & security-invariant suites (zero silent DB skips) |
| 4 | `pnpm --dir contracts exec hardhat test` | **37 passing** (`30` Solidity, `7` Node.js) | `AccessGovernance`, `FileRegistry`, `RrdsTimelockController`, `RrdsCid`, `RrdsEip712`, EIP-712 cross-language fixtures, §7.9 gas ceilings (`GasBounds.ts`), real `@safe-global/safe-contracts@1.4.1` `2-of-3` (`SafeGovernance.ts`) |
| 5 | `sh infra/besu-qbft/verify.sh` | **PASS** (`chainId=1337`, `rpcPeerCount=4`, `validatorCount=4`, `qbftCommittedBlock=72891+`) | 4 live QBFT validators sealing deterministic blocks; separate non-validator RPC node serving `127.0.0.1:8545` |
| 6 | `sh infra/ipfs-cluster/verify.sh` | **PASS** (`rrfs-cluster-1` & `rrfs-cluster-2` both `PINNED`, `Attempts: 0`, retrievable from `kubo` and `kubo2`) | Private-swarm 2-peer Kubo `0.43.1` + CRDT Cluster `1.1.6` pin quorum under RRDS UnixFS profile |
| 7 | `node contracts/scripts/besu-bootstrap.mjs status` | **PASS** (`latestBlock=72894`, 3x Safe v1.4.1 `threshold=2`, `deployer bypass=false`, `FILE_REGISTRY_ROLE live=true`, `activationBatch done=true`) | Real audited Safe v1.4.1 proxies & executed 24-hour (`86,400`s) timelock live on Besu |
| 8 | Live Rust Integration Suite (`metadata-store`, `chain-adapter`, `ipfs-adapter`, `indexer`, `gateway`, `rrds-tests` with `--ignored --test-threads=1` on `rrfs_indexer_test`) | **18 passed, 0 failed** (`metadata-store` 2, `chain-adapter` 1, `ipfs-adapter` 1, `indexer` 5, `gateway` 8, `rrds-tests` 1) | Real 4-role PostgreSQL RBAC (`rrfs_migrator`/`rrfs_indexer`/`rrfs_gateway`/`rrfs_audit_reader`), zero-mock Postgres+Besu+IPFS login challenge & `429` rate-limiting, live Besu revert/log/governance indexing, 8-way concurrency, dual-node Cluster failover, live `cli`->`gateway`->2-peer Cluster E2E + `OrphanBlobCleaner` unpin |
| 9 | `node contracts/scripts/verify-full-stack-e2e.mjs` | **10 / 10 stages PASSED, 0 failed** (`blocks 72990..73022`) | Zero-mock full-stack E2E (`cli` -> `gateway` as `rrfs_gateway` -> live Besu + `2-of-3` Safe + live 2-peer Cluster + PostgreSQL `18.6` -> `indexer` as `rrfs_indexer`): QBFT sealing, Safe enrollment & nested folders + EOA rejection, `RRDS_ENV=production` & forged token `401`, login challenge replay & `invalid_sig_src`/`member`/`src` `429` with victim isolation, raw plaintext `400` & `MIN_PIN_REPLICAS=5` fail-closed, `1.15 MiB` multi-chunk upload & Kubo CAR ciphertext opacity, `scan=clean` V1 download, EICAR V2 post-decryption `scan=flagged` warning without blocking open, historical fail-closed + Safe grant + append-only V3 restore, unauthorized share denial + decoupled envelope-update vs Safe ACL separation + Bob decrypt/write-denial/revocation + V4 fresh DEK, unbroken Keccak-256 audit chain + all 10 Besu lifecycle events, `logout`, and `--rebuild-projections` |
| 10 | Automated architecture/doc audit checks | **ALL PASSED** | Crate runtime dependency boundaries, per-host Compose template secret isolation, 14-slide HTML tag/structure integrity, zero legacy sharing-option shorthand outside ADRs, zero broken relative markdown links across audited docs, `sh -n scripts/demo-local.sh`, `node --check` on bootstrap & E2E scripts, `git diff --check` |

---

## 3. Independent Architecture & Security Boundary Audit

| Domain | Verified Implementation Truth (6 Dec 2026) | Status |
| --- | --- | --- |
| **Plaintext & DEK Isolation** | Verified `apps/cli`, `crates/application`, `crates/crypto`, `crates/key_custody`, and `crates/scanner` exclusively handle plaintext/DEKs (`Zeroizing` buffers). `services/gateway`, `services/indexer`, `crates/ipfs_adapter`, `crates/chain_adapter`, and `crates/metadata_store` never import `key_custody` at runtime or perform decryption. | **Verified** |
| **Pre-Upload & Post-Decryption Scanners** | `PreUploadScanner` (`DisabledScanner` default; CLI fails closed on `RRDS_SCANNER_MODE != disabled` until external AV/DLP is attached). Advisory `PostDecryptionScanner` (`HeuristicPostDecryptionScanner` enabled by default via `RRDS_POST_DECRYPT_SCANNER=heuristic`; flags EICAR, ELF/PE/Mach-O, disguised double extensions, encoded PowerShell, pipe-to-shell, VBA auto-exec macros, and embedded scripts while still saving the decrypted file and notifying the user of risk). | **Verified** |
| **Smart Contracts & Decoupled Sharing** | `AccessGovernance.setFilePermission` and `setHistoricalReadAccess` are strictly gated by `_requireFilePolicyAuthority` (`2-of-3` `organizationSafe`). `AccessGovernance.updateEnvelopeSet` allows an active Read-authorized member to advance an off-chain envelope CID pointer (`revision + 1`) via EIP-712 signature without mutating ACLs. Live E2E confirmed an unauthorized recipient remains blocked by gateway/contract ACL checks even if their HPKE envelope is added early. | **Verified** |
| **Authentication & Multi-Budget Rate Limiting** | One-time EIP-712 `LoginChallenge` persisted in PostgreSQL (`consumed_at` prevents replay across replicas). Independent PostgreSQL token buckets (`src:*`, `member:*`, `org:*`, `invalid_sig_src:*`) verified zero-mock against live PostgreSQL + Besu (`429 Too Many Requests` + victim isolation). | **Verified** |
| **Dual-Plane Auditing & PostgreSQL RBAC** | Plane 1: Besu QBFT immutable events mirrored into `indexed_contract_events`. Plane 2: `gateway_audit_events` serialized under `pg_advisory_xact_lock` with Keccak-256 hash chain (`0` broken links verified) and protected by `BEFORE UPDATE OR DELETE` (`0003`) + `BEFORE TRUNCATE` (`0006`) triggers + 4-role RBAC (`rrfs_migrator`, `rrfs_indexer`, `rrfs_gateway`, `rrfs_audit_reader`) verified live. | **Verified** |
| **IPFS Finality & Multi-Org Orphan Cleanup** | Confirmed `services/gateway/src/maintenance.rs::cleanup_orphan_blobs_once` treats **Besu QBFT** as the sole source of finality (never unpinning if `pending` tx, PostgreSQL projections, or authoritative Besu `getVersion`/`currentEnvelopeSet` reference the CID, failing closed on RPC errors). Production Byzantine Cluster unpin hardening is explicitly documented in `docs/operations/consortium-policies.md` §5 and `docs/architecture/infrastructure-consensus-and-audit.md` §4. | **Verified** |
| **Per-Host Config & Secret Separation** | Automated audit confirmed zero cross-host secret leaks across all 6 production templates under `infra/compose/{database,gateway,indexer,ipfs-peer,besu-validator,besu-rpc}.yaml`, and dedicated DB host placement vs. Gateway/Indexer is documented with full rationale. | **Verified** |

---

## 4. Code-vs-Documentation Discrepancies Found & Resolved During This Audit

The independent audit identified and corrected the following concrete doc-vs-code mismatches:

1. **Outdated Safe-vs-EOA claim in [`docs/threat-model.md`](../docs/threat-model.md):** Previously claimed local smoke tests used dev EOA placeholders pending Safe deployment. **Fixed** to accurately state that real audited Safe v1.4.1 `2-of-3` proxies are deployed, activated, and live-verified on Besu, while accurately scoping the residual dev caveat to local software owner keys (`contracts/secrets/besu-dev-accounts.json`).
2. **Stale snapshot status in [`contracts/README.md`](../contracts/README.md):** Previously stated the 24h timelock was still pending execution on 29 Nov. **Updated** to reflect live executed status (`FILE_REGISTRY_ROLE live: true`) and newly added `register-member [label]` and `grant-historical-read` bootstrap helpers.
3. **Unrunnable / mismatched demo steps in [`demo.md`](../demo.md):**
   - Section 3.3 and Section 5.5 lacked runnable one-liner commands for enrolling Bob and granting historical Read on V1 — added `register-member bob` and `grant-historical-read` to [`contracts/scripts/besu-bootstrap.mjs`](../contracts/scripts/besu-bootstrap.mjs) and wired exact commands into `demo.md`.
   - Fixed error status wording (`403` -> actual `401 unauthorized`), session path consistency (`/tmp/rrds-bob.session`), actual audit action names (`file.access`, `auth.session`), `PGPASSWORD` env injection on the `psql -U rrfs_gateway` tamper-rejection check, and added the advisory post-decryption EICAR scanner demonstration.
4. **Missing consolidated test catalog:** Added [`tests/README.md`](../tests/README.md) classifying all 5 test tiers (offline Rust, central `tests/`, Hardhat/Safe, live single-infra Rust, and zero-mock full-stack E2E) with exact commands and database safety rules.
5. **Stale root [`README.md`](../README.md) & [`infra/postgres/README.md`](../infra/postgres/README.md):** Updated `README.md` date from `28 November 2026` to `6 December 2026`, fixed the live PostgreSQL test command to include `-- --ignored`, split Indexer & Database hosts in the placement table, linked `tests/README.md`, `infrastructure-consensus-and-audit.md`, and `agentic_reviews/`, and updated `infra/postgres/README.md` + `init-roles.sql` comment to include migration `0007` tables.
6. **Updated consortium policies ([`docs/operations/consortium-policies.md`](../docs/operations/consortium-policies.md)):** Added §8 (Pre-Upload & Advisory Post-Decryption Scanning Policy), §9 (PostgreSQL HA & `rrfs_audit_reader` SIEM Continuity), and expanded §5 with Besu finality over IPFS Cluster CRDT and multi-org Byzantine unpin hardening.

---

## 5. Honest Remaining Limitations & Post-MVP Tracked Items

No hidden caveats—the following items remain intentionally post-MVP and are tracked in [`docs/architecture/infrastructure-consensus-and-audit.md`](../docs/architecture/infrastructure-consensus-and-audit.md) §7:

1. **Hardware Custody & KMS Signers:** MVP uses explicitly gated `DevelopmentKeyCustody` (CLI), `DevelopmentRelayerSigner` (gateway), and software owner keys for local Safe proxies (all rejected under `RRDS_ENV=production`). PKCS#11/HSM `KeyCustodyProvider`, KMS `RelayerSigner`, and hardware-wallet Safe signers remain post-MVP.
2. **Physical Multi-Host Consortium Deployment & mTLS:** Local verification runs 10 containers on one workstation (`MIN_PIN_REPLICAS=2`, loopback HTTP). Production requires separate organizational hosts, TLS/mTLS (`https://`, `sslmode=verify-full`), `MIN_PIN_REPLICAS >= 3`, PostgreSQL HA primary+standby, and multi-org IPFS Cluster unpin governance.
3. **External Antivirus / DLP Adapter:** `PreUploadScanner` defaults to `DisabledScanner`; `HeuristicPostDecryptionScanner` provides zero-dependency advisory heuristics (flagging suspicious patterns without blocking file open) and is not a substitute for enterprise OS/EDR antivirus.
4. **Minor Upstream Deprecation Notice:** `pnpm --dir contracts exec hardhat test` prints a non-fatal Hardhat 3 warning (`hre.network.connect() is deprecated; use hre.network.create() / getOrCreate()`). All 37 tests pass; worth migrating on the next Hardhat minor bump.
5. **Observability & SIEM Automation:** Structured JSON gateway logs with `X-Request-Id` and `rrfs_audit_reader` SQL role exist, while Prometheus `/metrics`, OpenTelemetry tracing, and scheduled off-host WORM SIEM shipping remain post-MVP.
