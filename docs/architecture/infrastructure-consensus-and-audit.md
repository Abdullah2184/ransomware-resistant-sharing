# Infrastructure, Consensus Finality, Auditing, and Production Placement

This document covers the operational architecture of the supporting
infrastructure layers: dual-plane auditing on Besu and PostgreSQL, PostgreSQL
migrations and 4-role RBAC, Besu QBFT validation and deterministic finalized
blocks, RPC node hardening, private IPFS / IPFS Cluster quorum mechanics and
direct-access mitigation, client-side `PreUploadScanner`, per-host configuration
separation, and the post-MVP roadmap.

---

## 1. Dual-Plane Auditing Architecture

RRDS separates auditing into two complementary, tamper-evident planes so
high-frequency routine reads never bloat blockchain state while every
authoritative mutation and every off-chain access decision remains forensically
verifiable (`TECHNICAL_SPECIFICATION.md` §§6, 7.4, 8.6, 10.4.7).

### Plane 1 — Authoritative On-Chain Ledger Audit (Hyperledger Besu QBFT)
- **What is recorded:** Every governance, identity, ACL, folder, version, and
  envelope-pointer state transition emits immutable Solidity events on Besu
  (`OrganizationRegistered`, `MemberRegistered`, `MemberKeyRegistered`,
  `MemberKeySuperseded`, `MemberStatusChanged`, `FolderCreated`, `FolderRenamed`,
  `FileCreated`, `VersionAppended`, `CurrentHeadAdvanced`, `ReadAccessGranted`,
  `ReadAccessRevoked`, `WriteAccessGranted`, `WriteAccessRevoked`,
  `HistoricalReadAccessGranted`, `HistoricalReadAccessRevoked`,
  `EnvelopeSetInitialized`, `EnvelopeSetUpdated`, and `RrdsTimelockController`
  `CallScheduled` / `CallExecuted` / `Cancelled`).
- **Off-chain mirror:** `services/indexer` persists every decoded finalized log
  verbatim in `indexed_contract_events` (keyed by `(chain_id, transaction_hash,
  log_index)`) and projects searchable read models.

### Plane 2 — Append-Only Off-Chain Gateway Audit (PostgreSQL)
- **Why Plane 2 exists:** Routine file reads (`POST .../access`,
  `GET .../content`, `GET .../envelope`), login challenges, session issuance/
  validation/revocation, failed signature attempts, rate-limit denials, and
  self-audited `GET /v1/audit` queries are **not** blockchain transactions.
  Recording them on-chain would leak access volume to the entire consortium and
  exhaust validator throughput. Instead, each organization's gateway commits
  them durably to its own PostgreSQL database.
- **Schema (`gateway_audit_events`, migrations `0003` and `0006`):**
  - `sequence BIGSERIAL PRIMARY KEY` — monotonic local sequence number.
  - `record JSONB NOT NULL` — structured event payload (`action`, `outcome`,
    `reason`, `actor_member_id`, `source_id` hashed IP, `chain_id`,
    `block_number` pinned QBFT head, `file_id`, `version`, `operation_id`,
    `restored_from_version`, timestamp).
  - `record_canonical TEXT NOT NULL` — deterministic canonical JSON byte string
    hashed into the chain.
  - `resource_type`, `resource_id`, `resource_version` — indexed filter columns.
  - `previous_hash BYTEA` (32 bytes) and `record_hash BYTEA UNIQUE` (32 bytes).
- **Tamper-Evident Hash Chain Construction (`services/gateway/src/store.rs`):**
  - Every audit append acquires a transaction-scoped PostgreSQL advisory lock
    (`pg_advisory_xact_lock`) so concurrent gateway replicas serialize chain
    extension without forks or race conditions.
  - Reads the latest `record_hash` (or 32 zero bytes for the genesis entry) and
    computes `record_hash = keccak256(previous_hash || canonical_json_bytes)`.
- **Append-Only Database Enforcement (Defense-in-Depth):**
  1. **Role privileges (`infra/postgres/init-roles.sql`):** `rrfs_gateway` holds
     `SELECT, INSERT` only on `gateway_audit_events` (`USAGE, SELECT` on its
     sequence). `rrfs_indexer` has **zero** privileges on any `gateway_*` table.
  2. **Database triggers:** `gateway_audit_no_update_or_delete` (`BEFORE UPDATE
     OR DELETE FOR EACH ROW`, migration `0003`) and `gateway_audit_no_truncate`
     (`BEFORE TRUNCATE FOR EACH STATEMENT`, migration `0006`) invoke
     `reject_gateway_audit_mutation()`, rejecting mutations even from higher
     privileged connections unless triggers are explicitly altered by a DBA.
- **Fail-Closed Release & Self-Audited Inspection:**
  - Sessions, signed `AccessLookup` responses, ciphertext CARv1 streams, and
    envelope-set downloads are released **only after** the PostgreSQL audit
    transaction commits. A database outage fails closed (`503`).
  - `GET /v1/audit` verifies an active authenticated member, appends its own
    `audit.query` row first, and returns only records belonging to that member.
  - Dedicated SIEM / compliance verifiers connect using `rrfs_audit_reader`
    (`SELECT`-only on `gateway_audit_events`) to walk `sequence` order and
    recompute every `previous_hash` → `record_hash` link.
- **Operational Telemetry:** All HTTP routes attach/echo `X-Request-Id` and emit
  structured JSON logs (`services/gateway/src/routes/middleware.rs`) strictly
  excluding plaintext, DEKs, private keys, bearer tokens, signatures, and
  database/Cluster passwords.

---

## 2. PostgreSQL Host Placement, Migrations, and 4-Role RBAC

### Separate Database Host Placement (and Why PostgreSQL Does Not Live on the Gateway Host)
In production, PostgreSQL does **not** live inside the Gateway or Indexer
processes or hosts. It runs on a dedicated **Organization Database Host**
(`infra/compose/database.yaml`, PostgreSQL `18.6`) isolated from both the
**Organization Gateway Host** (`infra/compose/gateway.yaml`) and the
**Organization Indexer Host** (`infra/compose/indexer.yaml`). Gateway and
Indexer connect over private/TLS networking using distinct least-privilege
credentials. (Only the single-machine developer Compose file `infra/compose.yaml`
co-locates containers for local testing.)

Key engineering justifications for separating PostgreSQL from Gateway:
1. **Audit-log tamper resistance & blast-radius containment:** Gateway is the
   only client-facing HTTP service in the org stack. Separating PostgreSQL onto
   its own host ensures a host-level compromise of Gateway yields only the
   least-privilege `rrfs_gateway` credential—the attacker cannot gain OS/root
   access to `/var/lib/postgresql`, local `postgres` superuser auth, or
   `rrfs_migrator`, preserving the append-only triggers and hash chain on
   `gateway_audit_events`.
2. **Shared state across services & horizontal Gateway replicas:** Both Gateway
   and Indexer (and, under HA, multiple load-balanced Gateway replicas) must
   share one PostgreSQL instance for single-use challenges, session revocation,
   rate-limit buckets, and advisory-locked audit chaining. Embedding PostgreSQL
   on a Gateway host prevents stateless rolling restarts and horizontal scaling.
3. **Stateless vs. stateful operations & resource isolation:** Gateway containers
   are stateless (`read_only: true`) and stream large encrypted blobs, whereas
   PostgreSQL requires stateful backups, WAL/PITR archiving, and predictable
   IOPS/RAM so heavy blob streaming cannot starve or OOM-kill audit commits.
4. **Negligible LAN latency:** Sub-millisecond private-VLAN SQL queries are
   dominated by Besu `eth_call` (`5–20 ms`), IPFS Cluster pinning (`50–500 ms`),
   and QBFT block periods (`2,000 ms`).
   *(Note: For tight-budget single-org deployments, co-locating Indexer +
   PostgreSQL on an internal non-client-facing host while keeping Gateway
   isolated is an acceptable middle ground; co-locating Gateway + PostgreSQL is
   not recommended because it collapses the audit isolation boundary.)*

### Versioned SQLx Migrations (`crates/metadata_store/migrations/`)
Schema lifecycle is managed exclusively by the standalone `rrds-migrate` binary
(`crates/metadata_store/src/bin/rrds-migrate.rs`) and `MigrationMode`:

| Migration | Scope |
| --- | --- |
| `0001_indexer_projections.sql` | `indexer_checkpoints`, `indexed_contract_events`, `indexer_projection_chain`, `organizations_projection`, `folders_projection`, `files_projection`, `versions_projection`, `access_projection`, `envelope_sets_projection` |
| `0002_indexer_identity_projections.sql` | `members_projection`, `member_keys_projection` |
| `0003_gateway_auth_audit.sql` | `gateway_login_challenges`, `gateway_sessions`, `gateway_used_access_nonces`, `gateway_rate_buckets`, `gateway_audit_events`, `gateway_audit_no_update_or_delete` trigger |
| `0004_historical_read_projection.sql` | `historical_read_access_projection` |
| `0005_gateway_session_revocation.sql` | `revoked_at` column on `gateway_sessions` for immediate `DELETE /v1/auth/session` revocation |
| `0006_postgres_hardening_indexes_and_audit_guard.sql` | `gateway_audit_no_truncate` trigger + composite indexes for audit queries, nested folder listings, event replay, and session pruning |
| `0007_relayed_transactions_and_orphans.sql` | `gateway_relayed_transactions` (crash-safe tx reconciliation) and `gateway_orphan_blobs` (safe orphan GC tracking) |

- **Startup Verification Default:** Both `services/gateway` and `services/indexer`
  default to `DATABASE_MIGRATION_MODE=verify`. At startup they read
  `_sqlx_migrations` (`SELECT`-only), confirm every embedded migration is
  applied with an exact SHA-384 checksum match, and refuse to start on mismatch.
  Neither service ever runs DDL in production.

### Four-Role Least-Privilege RBAC (`infra/postgres/init-roles.sql`)
1. **`rrfs_migrator`:** Owns schema DDL (`USAGE, CREATE`); used solely when
   running `rrds-migrate run` during deployments.
2. **`rrfs_indexer`:** `SELECT, INSERT, UPDATE, DELETE` on the 12 indexer &
   projection tables + `SELECT` on `_sqlx_migrations`. **Zero** privileges on
   any `gateway_*` table.
3. **`rrfs_gateway`:** `SELECT`-only on the 10 read-projection tables +
   `_sqlx_migrations`; `SELECT, INSERT, UPDATE, DELETE` on the 6 operational
   tables (`gateway_login_challenges`, `gateway_sessions`,
   `gateway_used_access_nonces`, `gateway_rate_buckets`,
   `gateway_relayed_transactions`, `gateway_orphan_blobs`); append-only
   `SELECT, INSERT` on `gateway_audit_events` (+ `USAGE, SELECT` on its
   sequence). **Cannot** alter projections or mutate/truncate audit rows.
4. **`rrfs_audit_reader`:** Optional read-only compliance/SIEM role with
   `SELECT` strictly on `gateway_audit_events`.

---

## 3. Besu QBFT Consensus, Deterministic Finalized Blocks, and RPC Hardening

### QBFT Validation Mechanism
- Hyperledger Besu `26.11.0` runs **QBFT** (Quorum Byzantine Fault Tolerant)
  consensus across `N >= 4` independent consortium validator hosts
  (`infra/compose/besu-validator.yaml`), tolerating up to `f = floor((N - 1) / 3)`
  Byzantine or offline validators (e.g., `3-of-4` quorum for `N = 4`).
- Each block height runs a round-based BFT protocol (`PRE-PREPARE` →
  `2f + 1 PREPARE` → `2f + 1 COMMIT`). Once a block collects `>= 2f + 1`
  validator commit seals, it achieves **instant deterministic finality** — there
  are no probabilistic forks or uncle reorganizations under honest supermajority.
- Validator signing keys live strictly on validator hosts (mounted read-only at
  `/node-key/key`, backed by HSM/KMS in production) and are completely separate
  from member keys and gateway relayer keys.

### Deterministic "Finalized" Block Mechanism
- **Why PoS `"finalized"` tag is not used:** Besu's generic JSON-RPC `"finalized"`
  block tag is an Ethereum Proof-of-Stake Beacon-chain construct and returns
  `Unknown block` on QBFT networks (see
  [`docs/adr/local-besu-qbft-network.md`](../adr/local-besu-qbft-network.md)).
  Under QBFT, `eth_getBlockByNumber("latest")` **is** the latest BFT-committed
  finalized block.
- **Single-Block Pinning in Gateway (`crates/chain_adapter::BesuClient`):**
  Every authorization check (`login`, `GET /v1/identities/{id}`,
  `POST .../access`, blob staging, downloads, writes) first calls
  `finalized_block()` to obtain `(number, hash)` and passes that **exact**
  `block_number` into all subsequent `eth_call` queries (`memberIdentity`,
  `hasReadAccess`, `hasWriteAccess`, `hasHistoricalReadAccess`, `fileHead`,
  `getVersion`, `currentEnvelopeSet`). This guarantees atomic point-in-time
  consistency (no torn reads across block boundaries) and records the exact
  `block_number` in `gateway_audit_events`.
- **Deterministic Indexing & Integrity Verification (`services/indexer`):**
  - Enforces `INDEXER_CONFIRMATION_POLICY=finalized` at startup (rejects any
    other policy).
  - Before scanning a new batch, reads `indexer_checkpoints` and verifies
    `eth_getBlockByNumber(checkpoint_number).hash == checkpoint_hash`. If the
    RPC node ever reports a divergent hash or lower head than the checkpoint,
    the indexer halts fail-closed rather than corrupting projections.
  - Fetches `eth_getLogs` in bounded batches (`INDEXER_BATCH_SIZE`), rejects any
    log with `removed == true`, cross-checks each log's `blockHash` against the
    canonical block header, and persists events + projections + updated
    checkpoint inside a single PostgreSQL transaction.
  - Runs periodic head reconciliation (`INDEXER_RECONCILIATION_INTERVAL_SECONDS`)
    comparing `files_projection` against `FileRegistry.getFileHead` at the
    current finalized block, and supports deterministic offline rebuilds via
    `--rebuild-projections` (from persisted `indexed_contract_events`) or
    `--reindex-from-chain` (from `INDEXER_START_BLOCK` without touching
    `gateway_audit_events`).

### RPC Node Hardening (`infra/compose/besu-rpc.yaml` & `besu-validator.yaml`)
1. **Validator vs. RPC Role Split:** Validators disable JSON-RPC completely
   (P2P `:30303` only). Application traffic (`gateway`, `indexer`) talks solely
   to a dedicated non-validator **Organization RPC Node** (`besu-rpc.yaml`) that
   carries no validator signing key and cannot participate in block sealing.
2. **Minimal RPC Surface:** `--rpc-http-api=ETH,NET,WEB3,QBFT` explicitly omits
   privileged/debug namespaces (`ADMIN`, `DEBUG`, `TRACE`, `TXPOOL`, `PERM`,
   `MINER`, `PERSONAL`).
3. **Host & Connection Controls:** `--host-allowlist` restricts `Host` headers
   (preventing DNS rebinding), `--rpc-http-max-active-connections=64` bounds
   concurrency, and `--rpc-http-port=8545` binds strictly to loopback or a
   private/mTLS management network — never the public internet or user endpoints.
4. **Client Transport Controls (`crates/chain_adapter`):** `BesuClient` disables
   HTTP redirects (`Policy::none()`), enforces bounded connect (`5s`) and
   request (`15s`) timeouts, uses bounded retry backoff on transient transport
   errors, refuses non-HTTPS non-loopback `BESU_RPC_URL` when
   `RRDS_ENV=production`, and signs all Type-2 transactions locally inside
   `RelayerSigner` (submitting only raw signed bytes via `eth_sendRawTransaction`
   so no private key ever touches the Besu node).

---

## 4. Private IPFS / IPFS Cluster Topology, Quorum Enforcement, and Direct-Access Mitigation

### How Kubo and IPFS Cluster Peers Work Together (and Where Each Lives)
In production, each participating consortium organization deploys **one storage
host** (`infra/compose/ipfs-peer.yaml`) containing two tightly paired services:
1. **Kubo `0.43.1` Daemon:** Stores encrypted 2-level UnixFS content packages
   (`manifest.json` + `chunks/00000001..N`) and immutable `KeyEnvelopeSet` raw
   blocks in a **private IPFS swarm** (`swarm.key`, public bootstrap peers
   cleared, private LAN DHT routing, `Addresses.Gateway ""` disabling the public
   HTTP gateway). Kubo connects to other organizations' Kubo daemons over P2P
   port `:4001` authenticated by the shared private `swarm.key`.
2. **IPFS Cluster `1.1.6` Peer (CRDT consensus):** Paired 1-to-1 with its local
   Kubo daemon over `/dns4/kubo/tcp/5001`. Cluster peers across organizations
   form a CRDT pin-orchestration mesh over port `:9096` authenticated by the
   shared 32-byte `cluster-secret`. Each Cluster peer exposes a BasicAuth-
   protected REST API (`:9094`, `cluster-api-password`) exclusively to its
   owning organization's gateway.

### Multi-Peer Quorum Enforcement (`crates/ipfs_adapter`)
- **Write path (`put_content_package`, `put_envelope_set`):**
  1. Gateway selects a healthy Kubo peer from `IPFS_API_URLS` (failing over
     across configured peers on transport failure) and imports the ciphertext
     with `pin=false`, verifying every returned raw SHA-256 CIDv1.
  2. Gateway submits a pin request to the IPFS Cluster REST API
     (`IPFS_CLUSTER_API_URL` / `IPFS_CLUSTER_API_URLS` failover, BasicAuth,
     redirects disabled).
  3. Cluster propagates the pin across consortium peers via CRDT; Kubo peers
     fetch the encrypted blocks over private Bitswap.
  4. Gateway polls `GET /pins/{cid}` until at least `MIN_PIN_REPLICAS`
     (**distinct** peer IDs; `2` in local dev, `>= 3` across separate org hosts
     in production) report status `pinned`, and verifies the root block CID.
- **Pre-commit verification (`ensure_replication`):** Before relaying any
  `FileRegistry` or `AccessGovernance` transaction to Besu, the gateway re-checks
  `GET /pins/{cid}` + root block presence (without blind repinning). If quorum
  is unsatisfied, the gateway fails closed with `503 replication_insufficient`
  and never commits an under-replicated CID to the blockchain.
- **Continuous monitoring, multi-org orphan cleanup & IPFS finality:**
  - **Who holds finality over IPFS?** **Hyperledger Besu QBFT** (`FileRegistry`
    + `AccessGovernance` finalized contract state) is the **sole source of
    finality** determining whether a CID is referenced or orphaned. IPFS / IPFS
    Cluster (`CRDT`) maintains only a convergent replicated pinset with zero
    semantic knowledge of ledger finality.
  - **How per-organization Gateways clean orphans safely:** Each organization's
    gateway tracks only blobs *it* staged or saw revert in its own PostgreSQL
    table (`gateway_orphan_blobs`). Because every upload generates a fresh
    random 256-bit DEK, random `EpochId`, and random `NoncePrefix`, an honest
    org's abandoned CID cannot accidentally collide with another org's finalized
    CID. `OrphanBlobCleaner` waits past `ORPHAN_RETENTION_SECONDS` (default
    `3600s`), checks that no `pending` tx in `gateway_relayed_transactions`,
    no PostgreSQL projection, and no authoritative **Besu QBFT** contract state
    (`FileRegistry.getVersion` / `AccessGovernance.currentEnvelopeSet`)
    references the CID (failing closed on RPC errors), and only then issues
    `DELETE /pins/{cid}` via its IPFS Cluster peer (which propagates through
    Cluster CRDT; Kubo reclaims unpinned blocks during local repo GC).
  - **Byzantine consortium hardening (production):** In adversarial multi-org
    consortia, Cluster `trusted_peers` / follower peering or a per-peer
    Besu-verifying unpin guard MUST prevent a compromised gateway in Org A from
    issuing `DELETE /pins/{cid}` against a CID that Besu still records as
    finalized for Org B.
  - `StorageHealthMonitor` continuously probes Kubo and Cluster health
    (`GATEWAY_STORAGE_HEALTH_INTERVAL_SECONDS`).

### Direct Endpoint Access to IPFS — Limitation and Mitigation
- **Why endpoints must never talk to IPFS directly:**
  1. Direct endpoint access would bypass the gateway's live-chain ACL checks,
     signed `AccessLookup` verification, and fail-closed PostgreSQL read-audit
     logging.
  2. Direct exposure of Kubo (`:5001`) or Cluster (`:9094`) APIs would let
     untrusted endpoints inject unauthenticated blobs, trigger unpins, or DoS
     storage peers.
- **Four-layer mitigation:**
  1. **Compile-time & CI crate isolation:** `apps/cli` cannot depend on
     `crates/ipfs_adapter` (verified on every CI push) and communicates strictly
     with `services/gateway` over HTTPS.
  2. **Disabled Kubo HTTP Gateway:** `start-kubo.sh` clears `Addresses.Gateway`
     so no unauthenticated HTTP CID gateway exists on storage nodes.
  3. **Private Network & Auth Isolation:** Kubo `:5001` and Cluster `:9094` bind
     to loopback / private org VLANs with Cluster BasicAuth (`cluster-api-password`)
     and private `swarm.key` / `cluster-secret` — never reachable from user
     workstations or the public internet.
  4. **Cryptographic defense-in-depth (residual consortium boundary):** Even if
     a malicious consortium storage operator accesses blocks directly on their
     own Kubo disk/P2P peer (which necessarily falls outside another
     organization's gateway read-audit visibility), every content chunk is
     encrypted with a per-version AES-256-GCM DEK + context-bound AAD and every
     DEK is wrapped under RFC 9180 HPKE for authorized recipients' X25519 keys.

---

## 5. Client-Side Malware Scanners: `PreUploadScanner` & `PostDecryptionScanner` (`crates/scanner`, `crates/ports`)

- **Architectural Role:** Defense-in-depth hooks running **strictly on the user
  endpoint** so plaintext never leaves client memory (gateways only ever handle
  ciphertext):
  1. **`PreUploadScanner` (`UploadService`, before encryption):**
     - Port `ports::PreUploadScanner` with `ScannerMode::{Disabled, Warn, Enforce}`
       and `ScanOutcome` / `ScanVerdict`.
     - Defaults to `crates/scanner::DisabledScanner` (`RRDS_SCANNER_MODE=disabled`).
       `apps/cli` **fails closed** at startup if an operator sets `warn` or
       `enforce` without an external scanner adapter attached.
  2. **Advisory `PostDecryptionScanner` (`DownloadService`, after verified decryption):**
     - Port `ports::PostDecryptionScanner` returning `PostDecryptionScanOutcome::{Skipped, Clean, Flagged { findings }}`.
     - **Enabled by default** on download (`RRDS_POST_DECRYPT_SCANNER=heuristic`,
       backed by `crates/scanner::HeuristicPostDecryptionScanner`; explicit
       opt-out via `disabled` / `DisabledPostDecryptionScanner`).
     - Inspects decrypted bytes and output filename for suspicious indicators
       (EICAR test signature, ELF/PE/Mach-O headers, disguised double
       extensions, encoded PowerShell / pipe-to-shell downloaders, Office VBA
       auto-exec macros, and embedded active script code).
     - **Intentionally non-blocking:** Even when suspicious indicators are
       flagged (`scan=flagged`), the verified file is **still saved** so opening
       is not disabled, while the CLI prints a prominent warning listing the
       findings so the user is notified of the risk before opening it.
- **Explicit Security Non-Goal:** Endpoint scanners are best-effort heuristics
  only; RRDS never treats a clean scan or valid EIP-712 signature as proof that
  a version is malware-free (there is intentionally no on-chain `trustedVersion`
  flag). Ransomware resilience relies on immutable append-only history and
  verified restore from a clean endpoint.

---

## 6. Production Per-Host Environment & Secret Separation

> **Cross-Host Rule:** Eliminating code duplication applies within a shared
> build/service codebase, **never** by sharing `.env` files, database roles, or
> private keys across distinct servers. In production, each host receives its
> own minimal environment/secret store; duplicating public chain coordinates
> (`BESU_CHAIN_ID`, contract addresses) across host configs is intentional and
> far safer than granting cross-host access.

| Host / Trust Domain | Owned Configuration Parameters (Per-Host `.env` / Secret Manager) | Must **Never** Live on This Host |
| --- | --- | --- |
| **User Endpoint (`apps/cli`)** | `RRDS_ENV=production`, `GATEWAY_URL` (`https://...`), `GATEWAY_AUDIENCE`, `BESU_CHAIN_ID`, `CONTRACT_ACCESS_GOVERNANCE_ADDRESS`, `CONTRACT_FILE_REGISTRY_ADDRESS`, `MIN_PIN_REPLICAS`, `RRDS_SCANNER_MODE`, `RRDS_SESSION_FILE` (`0600`), hardware `KeyCustodyProvider` (PKCS#11/HSM post-MVP; dev env keys rejected in production) | `DATABASE_URL`, `BESU_RPC_URL`, `IPFS_API_URLS`, `IPFS_CLUSTER_*`, `swarm-key`, `cluster-secret`, relayer key, validator keys |
| **Organization Gateway Host (`infra/compose/gateway.yaml`)** | `RRDS_ENV=production`, `GATEWAY_BIND`, `GATEWAY_AUDIENCE`, `DATABASE_URL` (**`rrfs_gateway`** role only), `DATABASE_MIGRATION_MODE=verify`, `DATABASE_MAX_CONNECTIONS`, `DATABASE_ACQUIRE_TIMEOUT_SECONDS`, `BESU_RPC_URL` (`https://`/private), `BESU_CHAIN_ID`, `CONTRACT_ACCESS_GOVERNANCE_ADDRESS`, `CONTRACT_FILE_REGISTRY_ADDRESS`, `IPFS_API_URLS`, `IPFS_CLUSTER_API_URL`, `IPFS_CLUSTER_USERNAME`, `IPFS_CLUSTER_PASSWORD_FILE` (`/run/secrets/...`), `MIN_PIN_REPLICAS` (`>= 3`), `DEFAULT_TX_GAS_LIMIT`, `TRANSACTION_CONFIRMATION_TIMEOUT`, `GATEWAY_*_RATE_LIMIT_*`, `GATEWAY_CHALLENGE_TTL_SECONDS`, `GATEWAY_SESSION_TTL_SECONDS`, `GATEWAY_MAX_CONCURRENT_STREAMS`, `GATEWAY_MAX_BLOB_UPLOAD_BYTES`, `ORPHAN_RETENTION_SECONDS`, `GATEWAY_STORAGE_HEALTH_INTERVAL_SECONDS`, HSM/KMS `RelayerSigner` credentials, TLS certs (Caddy) | `POSTGRES_PASSWORD`, `rrfs_migrator` / `rrfs_indexer` passwords, member private keys, plaintext files/DEKs, QBFT validator keys, Safe owner keys, `swarm-key`, `cluster-secret` |
| **Organization Indexer Host (`infra/compose/indexer.yaml`)** | `RRDS_ENV=production`, `DATABASE_URL` (**`rrfs_indexer`** role only), `DATABASE_MIGRATION_MODE=verify`, `DATABASE_MAX_CONNECTIONS`, `DATABASE_ACQUIRE_TIMEOUT_SECONDS`, `BESU_RPC_URL`, `BESU_CHAIN_ID`, `CONTRACT_TIMELOCK_ADDRESS`, `CONTRACT_ACCESS_GOVERNANCE_ADDRESS`, `CONTRACT_FILE_REGISTRY_ADDRESS`, `INDEXER_START_BLOCK`, `INDEXER_BATCH_SIZE`, `FINALITY_CHECK_INTERVAL`, `INDEXER_CONFIRMATION_POLICY=finalized`, `INDEXER_RECONCILIATION_INTERVAL_SECONDS` | `rrfs_gateway` / `rrfs_migrator` passwords, `IPFS_*` URLs/passwords, relayer keys, member keys, validator keys |
| **Organization Database Host (`infra/compose/database.yaml`)** | `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD`, role passwords provisioned in PostgreSQL (`rrfs_migrator`, `rrfs_indexer`, `rrfs_gateway`, `rrfs_audit_reader`), TLS server certs; migration runner (`rrds-migrate run`) uses `rrfs_migrator` only during maintenance windows | Relayer keys, member keys, validator keys, Kubo/Cluster secrets, plaintext files/DEKs |
| **Consortium Storage Peer Host (`infra/compose/ipfs-peer.yaml`, 1 per org)** | `IPFS_PROFILE=server`, `KUBO_BOOTSTRAP_MULTIADDRS`, `CLUSTER_CONSENSUS=crdt`, `CLUSTER_PEERNAME`, `CLUSTER_BOOTSTRAP_MULTIADDRS`, mounted secret files: `swarm-key`, `cluster-secret`, `cluster-api-password` | `DATABASE_URL`, Besu RPC/validator keys, relayer keys, member keys, DEKs/plaintext |
| **Consortium Besu Validator Host (`infra/compose/besu-validator.yaml`, 4+ independent orgs)** | `BESU_IMAGE`, `genesis.json`, `bootnodes.txt`, isolated validator private key (`/node-key/key` or HSM), P2P port `:30303` only | JSON-RPC exposure, `DATABASE_URL`, IPFS secrets, relayer keys, member keys, Safe owner keys |
| **Organization Besu RPC Host (`infra/compose/besu-rpc.yaml`)** | `BESU_IMAGE`, `genesis.json`, `bootnodes.txt`, `BESU_RPC_HOST_ALLOWLIST`, `BESU_RPC_BIND_IP` (private/mTLS), own non-validator P2P identity | Validator signing key, `DATABASE_URL`, IPFS secrets, relayer keys, member keys |
| **Governance / Safe Signer Devices (Hardware Wallets)** | Independent owner keys for `consortiumSafe`, `emergencySafe`, and `organizationSafe` (`2-of-3`+ thresholds) | Gateway/DB/IPFS/Validator operational credentials |

---

## 7. Post-MVP Production-Stage Modifications

The MVP validates the full cryptographic, smart-contract, storage-quorum,
indexing, and audit architecture end-to-end. Core domain logic (`crates/domain`),
encryption/HPKE/CARv1 (`crates/crypto`), application workflows
(`crates/application`), and audited Solidity contracts (`AccessGovernance`,
`FileRegistry`, `RrdsTimelockController`) require **no architectural redesign**
to move to production.

Transitioning from the local MVP to a multi-organization production deployment
requires the following concrete **code**, **infrastructure/configuration**, and
**governance** modifications (`TECHNICAL_SPECIFICATION.md` §§13, 15, 17):

### 7.1 Code-Level Modifications (Behind Existing Hexagonal Ports)

| Area | Target Crate / Port | Exact Modification Required |
| --- | --- | --- |
| **Endpoint Hardware Key Custody** | `crates/key_custody` (`ports::KeyCustodyProvider`) | Implement a PKCS#11 / hardware-HSM / OS-enclave provider reporting `private_keys_non_exportable = true` and `test_only = false` for secp256k1 EIP-712 signing and X25519 HPKE DEK unwrapping (or an ADR-approved RSA-OAEP fallback if target HSMs lack X25519). Wire provider selection into `apps/cli/src/main.rs` so `RRDS_ENV=production` succeeds without `RRDS_ALLOW_UNSAFE_DEV_CUSTODY`. |
| **Gateway KMS / HSM Relayer** | `crates/chain_adapter/src/relayer.rs` (`RelayerSigner`) | Implement an HSM/KMS-backed `RelayerSigner` (e.g., AWS KMS / HashiCorp Vault Transit / PKCS#11 secp256k1 signing) reporting `test_only = false`. Wire it into `services/gateway/src/main.rs` via `RELAYER_KEY_PROVIDER` so `RRDS_ENV=production` runs without `GATEWAY_ALLOW_UNSAFE_DEV_RELAYER`. |
| **External `PreUploadScanner` Adapter** | `crates/scanner` (`ports::PreUploadScanner`) | Add a concrete local ClamAV / YARA / enterprise DLP or entropy-anomaly adapter and wire `RRDS_SCANNER_MODE=warn\|enforce` in `apps/cli` (currently fails closed on non-`disabled` values until an adapter is attached). |
| **Observability & Metrics** | `services/gateway`, `services/indexer` | Export Prometheus `/metrics` (on a separate internal admin bind, never public) and OpenTelemetry trace spans for RPC latency, Cluster pin latency, `StorageHealthMonitor` peer health, `OrphanBlobCleaner` counts, rate-limit `429` rates, and indexer lag (`finalizedBlock - indexedBlock`). |
| **Desktop / Enterprise Client UI *(Optional)*** | New `apps/desktop` or `apps/gui` over `crates/application` | Reuse `crates/application` (`AuthService`, `UploadService`, `DownloadService`, `ShareService`) directly without duplicating cryptography or protocol logic. |

### 7.2 Infrastructure, Network & Configuration Modifications (Per Host)

| Layer | MVP Local Baseline | Production-Stage Modification |
| --- | --- | --- |
| **Environment Mode & Guards** | `RRDS_ENV=development` with explicit unsafe dev custody/relayer flags | Set `RRDS_ENV=production` on all hosts (`gateway.yaml`, `indexer.yaml`, client endpoints); remove all `*_ALLOW_UNSAFE_DEV_*` and `RRDS_ALLOW_INSECURE_HTTP` flags; store zero dev keys in env vars or disk. |
| **TLS / mTLS Transport** | Loopback HTTP (`127.0.0.1`) on one workstation | Terminate public/org HTTPS at Caddy / reverse proxy (`infra/compose/Caddyfile.example`) with org-CA or ACME certificates; enforce TLS/mTLS (`https://`, PostgreSQL `sslmode=verify-full`) between Gateway, Indexer, PostgreSQL, Besu RPC, and Kubo/Cluster over private consortium VPN/VLANs. |
| **Database Host (`database.yaml`)** | Single local Postgres container; no automated PITR | Run dedicated PostgreSQL `18.6` host (or managed HA Postgres) with TLS client/server auth, strong unique passwords per role (`rrfs_migrator`, `rrfs_indexer`, `rrfs_gateway`, `rrfs_audit_reader`), encrypted WAL archiving + Point-in-Time Recovery (PITR), and scheduled `rrfs_audit_reader` hash-chain verification shipping to an immutable external SIEM. |
| **IPFS / Cluster Storage (`ipfs-peer.yaml`)** | 2 local Kubo/Cluster containers on 1 host (`MIN_PIN_REPLICAS=2`, dynamic dev bootstrap) | Deploy 1 Kubo + Cluster peer per **independent consortium organization host** (`>= 3` orgs), rotate production `swarm-key` / `cluster-secret` / `cluster-api-password` via secret manager, configure static `KUBO_BOOTSTRAP_MULTIADDRS` & `CLUSTER_BOOTSTRAP_MULTIADDRS`, set `MIN_PIN_REPLICAS >= 3`, and keep Kubo `:5001` & Cluster `:9094` unreachable from user endpoints. |
| **Besu QBFT Network (`besu-validator.yaml`, `besu-rpc.yaml`)** | 4 local validators + 1 RPC container on 1 host; cleartext dev keys; `chainId=1337` | Generate a fresh production consortium genesis (unique production `chainId`, independent validator keys held in per-org HSM/KMS across `>= 4` physically separate org hosts, zero JSON-RPC on validators); harden per-org non-validator RPC nodes with strict `--host-allowlist`, private/mTLS ingress, and `--rpc-http-api=ETH,NET,WEB3,QBFT`. |
| **Governance & Smart Contracts (`contracts/`)** | Local dev EOA owners backing 3 Safe v1.4.1 `2-of-3` proxies | Deploy Safe v1.4.1 proxies owned by **hardware-wallet / institutional custody signers** across independent organizations (e.g., `ceil(2/3 * orgs)` for `consortiumSafe`, dedicated incident quorum for `emergencySafe`, per-org `2-of-3`+ for each `organizationSafe`); integrate Safe Transaction Service / ticketing to correlate `proposalId`s; complete the 24-hour `RrdsTimelockController` activation batch on the production chain. |
| **Gateway Scaling & DDoS Protection** | Single local `gateway` process | Deploy `2+` stateless `gateway` replicas behind a TLS load balancer + network-layer WAF/DDoS protection (PostgreSQL already coordinates shared challenges, sessions, rate buckets, and `pg_advisory_xact_lock`-serialized audit chains across replicas). |
| **Retention & Archive Governance** | All finalized pins kept indefinitely; only unreferenced orphans GC'd | Ratify a consortium retention/archival policy (via Consortium Safe governance) before enabling any automated pruning of historical finalized versions. |

### 7.3 Pre-Production Go-Live Verification Gate
Before admitting real organizational data:
1. Run `rrds-migrate verify` and confirm `infra/postgres/init-roles.sql` RBAC blocks `rrfs_gateway` mutations on projections/audit and blocks `rrfs_indexer` access to `gateway_*`.
2. Confirm `RRDS_ENV=production` starts cleanly with hardware/KMS `KeyCustodyProvider` and `RelayerSigner` (and still refuses software dev flags).
3. Verify `MIN_PIN_REPLICAS >= 3` across distinct organizational storage hosts and confirm user endpoints cannot reach Kubo `:5001`, Cluster `:9094`, PostgreSQL `:5432`, or Besu `:8545` directly.
4. Confirm Besu validators have zero JSON-RPC exposure, `consortiumSafe`/`emergencySafe`/`organizationSafe` thresholds & owners match ratified consortium policy, and deployer holds zero contract roles.
5. Run a staging rehearsal of the full 10-stage E2E flow (`login` + rate-limit `429` + multi-chunk upload + cross-org download + historical fail-closed + Safe ACL grant/revoke + append-only restore + unbroken `rrfs_audit_reader` hash chain + `--rebuild-projections`).
