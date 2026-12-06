# RRDS Consortium Operational & Governance Policies

**Canonical Reference:** [`docs/specifications/TECHNICAL_SPECIFICATION.md`](../specifications/TECHNICAL_SPECIFICATION.md) §17  
**Status:** Baseline consortium policy specification for MVP & multi-organization rollout

This document establishes concrete baseline policies for each deployment decision
identified in `TECHNICAL_SPECIFICATION.md` §17 so no security-critical behavior
is left implicit or silently guessed by application code.

---

## 1. Key Custody & HSM Boundary (§5.2, §5.5, §17 #1)

- **MVP baseline (current):** Local and prototype deployments run with the
  software `DevelopmentKeyCustody` (`crates/key_custody`) and
  `DevelopmentRelayerSigner` (`crates/chain_adapter`). Both providers explicitly
  report `test_only = true` and `private_keys_non_exportable = false`.
- **Mandatory refusal guard:** `CustodyStartupPolicy::Production`,
  `RelayerStartupPolicy::Production`, and `RRDS_ENV=production` refuse to start
  with software keys. Dev custody requires explicit local opt-in
  (`RRDS_ALLOW_UNSAFE_DEV_CUSTODY=true` for CLI; `GATEWAY_ALLOW_UNSAFE_DEV_RELAYER=true`
  with `RRDS_ENV=development` for gateway).
- **Post-MVP production requirement:** Production deployments MUST replace dev
  providers with hardware-backed `KeyCustodyProvider` (PKCS#11 / vendor HSM
  supporting secp256k1 EIP-712 signing + X25519/HPKE unwrap, or an ADR-approved
  RSA-OAEP alternative if hardware lacks X25519) and HSM/KMS-backed
  `RelayerSigner`.

## 2. Governance Authorities, Safe Thresholds & Timelocks (§7.5, §8.1, §17 #2)

- **Real threshold Safe smart accounts (verified live on Besu QBFT):** All three
  governance authorities MUST be audited Safe threshold proxy contracts
  (`@safe-global/safe-contracts` `1.4.1` `Safe` + `SafeProxyFactory`), never
  single-key EOAs:
  - **Consortium Safe:** minimum `2-of-3` (prototype) / `ceil(2/3 * orgs)`
    (production) controlling `RrdsTimelockController` (`minDelay = 86,400s`,
    24 hours) for `registerOrganization`, `changeOrganizationAuthority`,
    `reinstateMember`, and `FILE_REGISTRY_ROLE` activation.
  - **Emergency Safe:** minimum `2-of-3` (or dedicated incident-response quorum)
    holding `EMERGENCY_SUSPENDER_ROLE` only (`emergencySuspendMember`). Cannot
    grant ACLs, modify files, or reinstate members.
  - **Organization Safe:** per-organization threshold (`2-of-3` minimum)
    governing `registerMember`, `setMemberStatus`, `supersedeMemberKeys`,
    `setFilePermission`, `setHistoricalReadAccess`, `setFilePolicyAuthority`,
    and `FileRegistry` folder/metadata administration (`createFolder`,
    `renameFolder`, `updateFileMetadata`, `setFileStatus`).
  - **Signer Custody:** Local development verification deploys real audited Safe
    v1.4.1 `2-of-3` proxy contracts backed by local software owner keys
    (`contracts/secrets/besu-dev-accounts.json`); production deployments MUST
    replace those owner keys with independent hardware-wallet / institutional
    HSM signers across separate legal/operational custodians.
- **Gateway boundary (§8.1 deviation note):** ACL mutations and membership
  lifecycle transitions execute directly through the relevant Safe multisig
  against Besu rather than via an unguarded gateway relayer endpoint.
  `POST /v1/files/{fileId}/versions/{version}/envelopes` relays only
  member-signed `EnvelopeSetUpdate` payloads (advancing the off-chain IPFS
  envelope pointer without mutating any on-chain ACLs; recipients still require
  an independent Read ACL grant from the Organization Safe — see
  [`docs/adr/governance-authority-and-timelock.md`](../adr/governance-authority-and-timelock.md)).

## 3. Organization Onboarding & Member Identity Proofing (§9.1, §17 #3)

1. **Out-of-band identity verification:** Before calling `registerOrganization`
   (Consortium Safe + 24h timelock) or `registerMember` (Organization Safe),
   administrators verify legal entity / employee identity through enterprise
   directory / PKI / HR controls out-of-band.
2. **Cryptographic proof of possession:** Member enrollment requires a valid
   EIP-712 `MemberKeyProof` signed by the member's `secp256k1` signing key
   binding `(memberId, organizationId, signingAddress, encryptionPublicKey,
   signingKeyVersion, encryptionKeyVersion, nonce, deadline)`.
3. **Key rotation & compromise:** Key changes MUST use `supersedeMemberKeys`
   (incrementing key versions monotonically and preserving historical key audit
   records) rather than out-of-band overwrite. Suspected compromise triggers
   immediate `emergencySuspendMember`, forensic audit review, and governed key
   supersession before `reinstateMember`.

## 4. Multi-Organization Storage Replication Policy (§9.2 #6, §10.4.3, §17 #4)

- **Replica independence:** Local development uses `MIN_PIN_REPLICAS=2` on one
  host solely for functional verification. Production deployments MUST set
  `MIN_PIN_REPLICAS >= 3` across **separate organizational hosts and failure
  domains** using [`infra/compose/ipfs-peer.yaml`](../../infra/compose/ipfs-peer.yaml).
- **Network isolation:** Kubo (`/api/v0/*`) and IPFS Cluster (`/pins/*`) admin
  APIs MUST be bound to private/internal networks or loopback behind TLS and
  authenticated Cluster credentials; endpoints MUST retrieve ciphertext solely
  through the organization gateway.
- **Health monitoring:** Each gateway runs a continuous `StorageHealthMonitor`
  (`GATEWAY_STORAGE_HEALTH_INTERVAL_SECONDS`, default `30`s) alerting operators
  whenever healthy Kubo or Cluster peer counts fall below total configured peers.

## 5. File Size, Retention, Multi-Org Orphan Cleanup & IPFS Finality (§7.13, §9.2 #10, §17 #5)

- **Upload & chunk bounds:** Default maximum ciphertext package upload size is
  `64 MiB` (`GATEWAY_MAX_BLOB_UPLOAD_BYTES=67108864`, configurable up to
  `512 MiB` with `1 MiB` AES-256-GCM chunks per
  [`docs/adr/content-package-unixfs-profile.md`](../adr/content-package-unixfs-profile.md)).
- **Source of finality over IPFS storage:** **Hyperledger Besu QBFT**
  (`FileRegistry` and `AccessGovernance` finalized contract state) is the **sole
  authoritative source of finality** determining whether a CID is referenced or
  orphaned. IPFS and IPFS Cluster (`CRDT`) maintain only a replicated pinset
  with zero semantic awareness of file lifecycle finality.
- **Historical version retention:** Finalized file versions and active envelope
  sets are **never unpinned** automatically; any future archival/pruning requires
  an explicit consortium governance policy.
- **Multi-org safe orphan cleanup (`OrphanBlobCleaner`):**
  - Each organization's gateway tracks only the blobs *it* staged or saw revert
    in its own PostgreSQL table (`gateway_orphan_blobs`, `status = candidate`),
    transitioning rows to `referenced` immediately on chain commit or
    reconciliation. Because every upload encrypts with a fresh random 256-bit
    DEK, random `EpochId`, and random `NoncePrefix`, an abandoned CID from
    Organization A cannot accidentally collide with a finalized CID from
    Organization B.
  - `OrphanBlobCleaner` only unpins candidates older than
    `ORPHAN_RETENTION_SECONDS` (default `3600`s) **after** confirming:
    1. No `pending` row in `gateway_relayed_transactions` references the CID,
    2. No row in local PostgreSQL projections references the CID, AND
    3. Authoritative Besu QBFT state (`FileRegistry.getVersion` /
       `AccessGovernance.currentEnvelopeSet`) does not reference the CID (any
       Besu RPC error fails closed and skips unpinning).
  - **Byzantine consortium hardening (production requirement):** Because IPFS
    Cluster `CRDT` replicates `DELETE /pins/{cid}` across peers that trust one
    another, production multi-organization clusters MUST enforce either
    restricted Cluster `trusted_peers` / follower peering or a per-peer
    Besu-verifying unpin guard so a compromised gateway in one organization
    cannot issue `DELETE /pins/{cid}` against a CID that Besu still records as
    finalized.

## 6. Historical Sharing & Metadata Visibility Policy (§6.3, §17 #6, #7)

- **Historical sharing default:** Granting file-level `Read` covers the current
  head version and future versions only. Access to older versions requires an
  explicit version-scoped `setHistoricalReadAccess` grant by the Organization
  Safe plus a corresponding key-envelope update for each selected historical
  version; revoking file-level `Read` automatically invalidates historical read
  access.
- **Metadata visibility:** Visible `displayName` and `parentFolderId` are stored
  on-chain in `FileRegistry` for consortium browsing. Any confidential title,
  notes, or classification metadata MUST be encrypted inside chunk-0 private
  metadata (`AES-256-GCM`), never placed in on-chain display names or events.

## 7. Emergency Access Recovery Governance (§9.7, §17 #8)

- **No undocumented admin bypass:** Neither gateway operators, database admins,
  nor Besu validators can decrypt files or grant themselves Read ACL access.
- **Escrow / multi-reader continuity:** Organizations requiring business-continuity
  recovery if an individual member loses key custody MUST include a governed
  organization recovery identity (held under threshold/offline custody) in the
  file's authorized Read ACL and envelope sets at upload/share time, or have an
  already-authorized co-reader re-wrap the version DEK via a member-signed
  relayed envelope-set update (`cli share`) after Organization Safe Read ACL
  approval.
- **Append-only incident recovery:** Restoring a clean version after ransomware
  follows [`docs/runbooks/ransomware-recovery.md`](../runbooks/ransomware-recovery.md),
  re-encrypts verified plaintext under a fresh DEK, appends a new head version
  recording `restoredFromVersion` in the hash-chained `file.version_restore`
  audit stream, and preserves all corrupted versions for forensic audit.

## 8. Client-Side Malware Scanning Policy (Pre-Upload & Post-Decryption) (§14)

All malware and anomaly scanning runs **strictly on the user endpoint** so
plaintext never leaves client memory:

- **Pre-Upload Scanner (`PreUploadScanner`):** Defaults to `DisabledScanner`
  (`RRDS_SCANNER_MODE=disabled`) in the MVP. Setting `warn` or `enforce` without
  an active external AV/DLP adapter fails closed at CLI startup. Production
  deployments may plug ClamAV, YARA, or enterprise DLP behind `PreUploadScanner`.
- **Advisory Post-Decryption Scanner (`PostDecryptionScanner`):** Enabled by
  default on download (`RRDS_POST_DECRYPT_SCANNER=heuristic`, backed by
  `HeuristicPostDecryptionScanner`; explicit opt-out via `disabled`). Runs
  immediately after CARv1 integrity and AES-256-GCM decryption succeed,
  inspecting decrypted content and output filename for suspicious indicators
  (EICAR test vector, ELF/PE/Mach-O headers, double-extension masquerading,
  encoded PowerShell / remote shell-pipe downloaders, Office VBA auto-exec
  macros, embedded active script code).
- **Non-blocking risk notification:** Post-decryption scanning **never disables**
  saving or opening a decrypted file; instead it flags the download
  (`scan=flagged`) and prints a prominent warning listing findings so the user
  can inspect or quarantine the file before opening.
- **Explicit security limit:** Neither pre-upload nor post-decryption scanning
  is a substitute for OS/EDR endpoint protection, immutable version history, or
  human/operational review during incident recovery.

## 9. Database High Availability & Off-Host Audit Continuity (§7.4, §10.4.7)

- Each organization runs its own dedicated PostgreSQL `18.6` database tier
  separated from its client-facing Gateway host(s) (`infra/compose/database.yaml`).
- Production organizations MUST deploy PostgreSQL in **High Availability**
  (primary + standby with automatic failover and encrypted PITR/WAL backups) so
  fail-closed audit commits do not create a single-node availability outage.
- Organizations SHOULD run a scheduled read-only verifier under
  `rrfs_audit_reader` that validates the `gateway_audit_events` Keccak-256 hash
  chain and ships checkpoints (`sequence` + `record_hash`) to an external
  immutable/WORM SIEM.
