# RRDS MVP End-to-End Demonstration Guide

This guide walks a maintainer step-by-step through demonstrating the complete
**Blockchain-Based Ransomware-Resistant Data Sharing (RRDS)** MVP — from tool
and infrastructure verification through QBFT consensus validation, audited Safe
v1.4.1 (`2-of-3`) governance, least-privilege indexer and gateway operation,
client-side encrypted upload/download, advisory post-decryption malware
flagging, append-only ransomware recovery, Safe-governed ACL changes,
zero-re-encryption sharing, revocation, and dual-plane auditing.

Every command matches the implemented architecture (Rust `1.99.1`, Solidity
`0.8.34` / `@safe-global/safe-contracts@1.4.1`, Hyperledger Besu `26.11.0`
QBFT, Kubo `0.43.1`, IPFS Cluster `1.1.6`, PostgreSQL `18.6`).

---

## Quick-Start: Where Should You Start?

| Your Current Environment State | Where to Start | What to Skip |
| --- | --- | --- |
| **Fresh machine** (nothing installed, built, or deployed yet) | Start at **[Section 1](#1-prerequisites-package-verification--build)** and follow sequentially through Section 7. | Nothing (note: Section 3.2 includes a real **24-hour** `RrdsTimelockController` delay before activation). |
| **Docker infra, PostgreSQL migrations, & Safe/contracts already deployed and activated** *(most repeat demos — Terminal 1 & 2 stopped)* | Verify containers (`docker ps`), run optional 1-minute proofs in **[Section 2.4](#24-verify-all-10-containers--infrastructure-health)** & **[Section 3.2 status](#32-deploy-or-verify-audited-safe-v141-2-of-3-governance--contracts)**, then start **[Section 4](#4-start-indexer--gateway-least-privilege-runtime)**. | **Skip** Sections 1, 2.1 `init-secrets.sh`, 2.2 steps 1–3, 2.3 `prepare.sh`, and **never re-run** Section 3.2 `deploy`/`schedule`/`execute` (re-deploying triggers a fresh 24-hour timelock wait). |
| **Everything is ALREADY running** (all 10 containers + Terminal 1 Indexer + Terminal 2 Gateway are live) | Jump straight to **[Section 5](#5-user-commands-indexing-downloading--ransomware-recovery)** (re-run `cli login` in Terminal 3 if >15 minutes have elapsed, then upload a fresh file). | Skip Sections 1–4 completely. |

### Four-Terminal Layout Used Throughout This Guide

Every command block below is explicitly tagged with which terminal window to
use so environment variables (`$FILE_ID`, `$BOB_MEMBER_ID`, DB credentials, and
session paths) never collide:

- **`[Terminal 1 — Indexer]`**: Runs `./target/debug/indexer` as least-privilege `rrfs_indexer` (also used for Section 7.3 `--rebuild-projections`).
- **`[Terminal 2 — Gateway]`**: Runs `./target/debug/gateway` as least-privilege `rrfs_gateway` (keep visible to show live structured JSON request logs and `X-Request-Id`).
- **`[Terminal 3 — Alice & Admin/Safe]`**: Runs Alice's `cli` commands, `besu-bootstrap.mjs` `2-of-3` Safe governance commands, IPFS Cluster pin checks, and PostgreSQL audit queries.
- **`[Terminal 4 — Bob]`**: Runs Bob's `cli` commands with Bob's own keys and separate session file (`/tmp/rrds-bob.session`).

---

## 0. Production Topology vs. Local Demo Environment

> **Important — Separate Systems in Production:**
> In a real consortium deployment, RRDS infrastructure is **never** co-located
> on one machine. Each trust domain runs on separate hosts and administrative
> boundaries using the per-role templates in
> [`infra/compose/`](infra/compose/README.md), the per-host secret map in
> [`docs/architecture/infrastructure-consensus-and-audit.md`](docs/architecture/infrastructure-consensus-and-audit.md),
> and [`docs/operations/consortium-policies.md`](docs/operations/consortium-policies.md):
>
> | Trust Domain / Host | Production Template | Local Demo Co-Location |
> | --- | --- | --- |
> | **4+ Independent Consortium Validators** (no JSON-RPC) | [`infra/compose/besu-validator.yaml`](infra/compose/besu-validator.yaml) | `validator1`–`validator4` in [`infra/besu-qbft/compose.yaml`](infra/besu-qbft/compose.yaml) |
> | **Organization Non-Validator Besu RPC Node** | [`infra/compose/besu-rpc.yaml`](infra/compose/besu-rpc.yaml) | `rpcnode` (`127.0.0.1:8545`) in [`infra/besu-qbft/compose.yaml`](infra/besu-qbft/compose.yaml) |
> | **Consortium Member Storage Peers** (1 per org) | [`infra/compose/ipfs-peer.yaml`](infra/compose/ipfs-peer.yaml) | `kubo`/`kubo2` + `cluster1`/`cluster2` in [`infra/compose.yaml`](infra/compose.yaml) |
> | **Organization Dedicated PostgreSQL `18.6` Host** | [`infra/compose/database.yaml`](infra/compose/database.yaml) | `postgres` (`127.0.0.1:5432`) in [`infra/compose.yaml`](infra/compose.yaml) |
> | **Organization Indexer Host** (`rrfs_indexer`) | [`infra/compose/indexer.yaml`](infra/compose/indexer.yaml) | Local `./target/debug/indexer` (`[Terminal 1]`) |
> | **Organization Gateway Host** (`rrfs_gateway` + TLS) | [`infra/compose/gateway.yaml`](infra/compose/gateway.yaml) + [`Caddyfile.example`](infra/compose/Caddyfile.example) | Local `./target/debug/gateway` (`[Terminal 2]`) |
> | **End-User Workstations** (ONLY plaintext & DEK zone) | [`apps/cli`](apps/cli/README.md) with hardware key custody | Local `./target/debug/cli` (`[Terminal 3 & 4]`) |

> **MVP Key Custody & Secret Hygiene:**
> - This MVP uses `DevelopmentKeyCustody` (CLI) and `DevelopmentRelayerSigner`
>   (gateway), gated by `RRDS_ALLOW_UNSAFE_DEV_CUSTODY=true` and
>   `GATEWAY_ALLOW_UNSAFE_DEV_RELAYER=true` under `RRDS_ENV=development`. All
>   services refuse unsafe dev flags and placeholder secrets when
>   `RRDS_ENV=production`.
> - Never print, copy, commit, or replace `.env`, `infra/ipfs-cluster/secrets/*`,
>   `contracts/secrets/*`, or `infra/besu-qbft/networkFiles/keys/*`.
> - Never run `docker compose down -v` (wiping Besu volumes creates a brand-new
>   chain and invalidates deployed Safe/contract addresses).

---

## 1. Prerequisites, Package Verification, & Build *(Skip if Already Built)*

### 1.1 Verify Installed Toolchains & Packages

**`[Terminal 3 — Alice & Admin/Safe]`**
```shell
# Verify required CLI tools and pinned toolchain versions
docker --version
docker compose version
rustc --version        # expected: 1.99.x
cargo --version
node --version         # expected: v26.13.x
pnpm --version         # expected: 12.18.x
python3 --version
curl --version | head -n 1

# Verify local .env exists (without printing its contents) and contracts deps are installed
test -f .env && echo ".env present" || echo "MISSING .env — copy from .env.example and set random passwords"
test -d contracts/node_modules && echo "contracts/node_modules present" || echo "Run: pnpm --dir contracts install --frozen-lockfile"
```

**What this establishes:** Confirms the exact pinned Rust, Node.js, pnpm, and
Docker Compose v2 runtimes are available and that the git-ignored `.env` and
Hardhat/Safe `node_modules` dependencies are present before starting services.

### 1.2 Build Rust Binaries & Compile Solidity Contracts

**`[Terminal 3 — Alice & Admin/Safe]`**
```shell
# Build standalone migrator, indexer, gateway, and user CLI (offline, locked)
cargo build --workspace --locked --offline

# Compile Solidity contracts (AccessGovernance, FileRegistry, RrdsTimelockController)
pnpm --dir contracts exec hardhat compile

# Confirm all four Rust binaries exist
ls -lh ./target/debug/rrds-migrate ./target/debug/indexer ./target/debug/gateway ./target/debug/cli
```

**What this establishes:** Compiles the entire 12-crate Rust workspace offline
against `Cargo.lock` (producing `rrds-migrate`, `indexer`, `gateway`, and `cli`)
and verifies the optimized Solidity `0.8.34` artifacts (`AccessGovernance`
`17,475` runtime bytes, well below the `24,576`-byte EIP-170 ceiling).

---

## 2. Infrastructure Setup & Health Verification

### 2.1 Private 2-Peer IPFS / IPFS Cluster & PostgreSQL `18.6`

**`[Terminal 3 — Alice & Admin/Safe]`**
```shell
# First-time only (idempotent; skips if secrets already exist):
sh infra/ipfs-cluster/init-secrets.sh

# Start (or ensure running) PostgreSQL + 2 Kubo daemons + 2 CRDT Cluster peers:
docker compose --env-file .env -f infra/compose.yaml up -d
```

### 2.2 PostgreSQL Roles, Migrations (`0001`–`0007`), & RBAC *(Steps 1–3 First-Time Only)*

In production, `rrfs_migrator` owns DDL, while `rrfs_gateway` and
`rrfs_indexer` connect with least-privilege roles and
`DATABASE_MIGRATION_MODE=verify`.

**`[Terminal 3 — Alice & Admin/Safe]`**
```shell
set -a && . ./.env && set +a

# --- FIRST-TIME ONLY (Steps 1–3; skip on repeat demos) ---
# 1. Create least-privilege roles and the `rrfs` schema
docker compose --env-file .env -f infra/compose.yaml exec -T postgres \
  psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
  -v migrator_pw="$RRFS_MIGRATOR_PASSWORD" \
  -v gateway_pw="$RRFS_GATEWAY_PASSWORD" \
  -v indexer_pw="$RRFS_INDEXER_PASSWORD" <<'SQL'
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rrfs_migrator') THEN
    EXECUTE format('CREATE ROLE rrfs_migrator LOGIN PASSWORD %L', :'migrator_pw');
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rrfs_gateway') THEN
    EXECUTE format('CREATE ROLE rrfs_gateway LOGIN PASSWORD %L', :'gateway_pw');
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rrfs_indexer') THEN
    EXECUTE format('CREATE ROLE rrfs_indexer LOGIN PASSWORD %L', :'indexer_pw');
  END IF;
END $$;
CREATE SCHEMA IF NOT EXISTS rrfs AUTHORIZATION rrfs_migrator;
ALTER ROLE rrfs_migrator SET search_path = rrfs;
ALTER ROLE rrfs_gateway  SET search_path = rrfs;
ALTER ROLE rrfs_indexer  SET search_path = rrfs;
SQL

# 2. Apply migrations 0001–0007 as rrfs_migrator
DATABASE_URL="postgres://rrfs_migrator:${RRFS_MIGRATOR_PASSWORD}@127.0.0.1:5432/${POSTGRES_DB}" \
  ./target/debug/rrds-migrate run

# 3. Apply least-privilege RBAC grants (infra/postgres/init-roles.sql)
docker compose --env-file .env -f infra/compose.yaml exec -T postgres \
  psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
  -c "SET search_path = rrfs;" \
  -f - < infra/postgres/init-roles.sql
```

**`[Terminal 3 — Alice & Admin/Safe]`** *(Safe to run on every demo — proves read-only migration verification)*
```shell
set -a && . ./.env && set +a
DATABASE_URL="postgres://rrfs_indexer:${RRFS_INDEXER_PASSWORD}@127.0.0.1:5432/${POSTGRES_DB}" \
  ./target/debug/rrds-migrate verify
DATABASE_URL="postgres://rrfs_gateway:${RRFS_GATEWAY_PASSWORD}@127.0.0.1:5432/${POSTGRES_DB}" \
  ./target/debug/rrds-migrate verify
```

**What this establishes:** Both runtime services validate exact SHA-384
migration checksums (`0001`–`0007`) against `_sqlx_migrations` using read-only
role credentials with **zero** DDL privileges.

### 2.3 Permissioned 4-Validator + 1-RPC Hyperledger Besu `26.11.0` QBFT Network

**`[Terminal 3 — Alice & Admin/Safe]`**
```shell
# First-time only (refuses to overwrite existing validator keys/genesis):
sh infra/besu-qbft/prepare.sh

# Start (or ensure running) all 4 QBFT validators + 1 non-validator RPC node:
docker compose --env-file .env -f infra/besu-qbft/compose.yaml up -d
```

### 2.4 Verify All 10 Containers & Infrastructure Health *(Great Live Opening Check)*

**`[Terminal 3 — Alice & Admin/Safe]`**
```shell
# 1. Confirm all 10 containers (5 storage/DB + 5 Besu QBFT) are up
docker ps --format "table {{.Names}}\t{{.Status}}"

# 2. Verify private 2-peer Kubo/IPFS Cluster quorum (RRDS UnixFS profile)
sh infra/ipfs-cluster/verify.sh

# 3. Verify 4 QBFT validators sealing deterministic blocks via the RPC-only node
sh infra/besu-qbft/verify.sh
```

Expected output:
- `docker ps` shows `postgres`, `kubo`, `kubo2`, `cluster1`, `cluster2`, `validator1`–`validator4`, and `rpcnode` all `Up`.
- `infra/ipfs-cluster/verify.sh` prints `rrfs-cluster-1 : PINNED` and `rrfs-cluster-2 : PINNED` (`Attempts: 0`) and confirms retrieval from both `kubo` and `kubo2`.
- `infra/besu-qbft/verify.sh` prints `chainId=1337`, `rpcPeerCount=4`, `qbftCommittedBlock=<N>`, `validatorCount=4`.

**What this establishes:** Proves the private IPFS swarm replicates across 2
independent Cluster peers (with public HTTP gateway disabled) and the 4-node
Besu QBFT quorum (`N = 4 >= 3f + 1`) is actively sealing finalized blocks behind
a hardened non-validator RPC node.

---

## 3. Organization, Node, Block, & Safe Governance Validation

### 3.1 Inspect Live QBFT Consensus & Block Sealing *(Optional Technical Deep Dive)*

**`[Terminal 3 — Alice & Admin/Safe]`**
```shell
# Confirm chain ID (0x539 = 1337) and 4 active QBFT validators
curl -sS -X POST http://127.0.0.1:8545 -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' && echo
curl -sS -X POST http://127.0.0.1:8545 -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":2,"method":"qbft_getValidatorsByBlockNumber","params":["latest"]}' && echo

# Confirm block height advances with QBFT RLP commit seals in extraData
curl -sS -X POST http://127.0.0.1:8545 -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":3,"method":"eth_getBlockByNumber","params":["latest",false]}' \
  | python3 -c 'import json,sys; b=json.load(sys.stdin)["result"]; print(f"block={int(b[\"number\"],16)} hash={b[\"hash\"]} parent={b[\"parentHash\"]} extraDataLen={len(b[\"extraData\"])}")'
```

**What this establishes:** Demonstrates real Byzantine fault-tolerant block
production (instant deterministic finality with QBFT commit seals in
`extraData`) and confirms JSON-RPC is served strictly by the non-validator
`rpcnode` (`127.0.0.1:8545`), never by validators.

### 3.2 Deploy (First-Time Only) or Verify Audited Safe v1.4.1 (`2-of-3`) Governance & Contracts

> **Repeat Demos — STOP & READ:** If contracts are already deployed and
> activated, **skip `init-dev-accounts`, `deploy`, `schedule`, and `execute`**
> and run **ONLY `status`** below.

**`[Terminal 3 — Alice & Admin/Safe]`** *(First-time fresh chain ONLY)*
```shell
node contracts/scripts/besu-bootstrap.mjs init-dev-accounts
node contracts/scripts/besu-bootstrap.mjs deploy
node contracts/scripts/besu-bootstrap.mjs schedule
# Wait 24 hours (86,400s non-bypassable RrdsTimelockController delay), then:
node contracts/scripts/besu-bootstrap.mjs execute
```

**`[Terminal 3 — Alice & Admin/Safe]`** *(Run on EVERY demo to prove live Safe governance)*
```shell
node contracts/scripts/besu-bootstrap.mjs status
```

Point out these verified on-chain lines to your audience:
- `consortiumSafe`, `emergencySafe`, and `organizationSafe` each report **`threshold=2`** (real `@safe-global/safe-contracts@1.4.1` `2-of-3` proxies, not single-key EOAs).
- `timelock.minDelay: 86400s` (24-hour consortium delay) and `activationBatch state: done=true`.
- `deployer admin bypass: timelock=false, governance=false` (zero single-admin backdoor).
- `FILE_REGISTRY_ROLE live: true` and `demoOrg authority` equals `organizationSafe`.

**What this establishes:** Proves separation of governance powers on-chain:
no deployer or EOA holds admin authority, consortium changes require a 24-hour
timelock, `emergencySafe` can only suspend, and `organizationSafe` governs
members, folders, and file ACLs.

### 3.3 Enroll Demo Members (Alice & Bob) via `2-of-3` `organizationSafe`

**`[Terminal 3 — Alice & Admin/Safe]`** *(Idempotent — safe to run on every demo; prints "already active" if enrolled)*
```shell
node contracts/scripts/besu-bootstrap.mjs register-member
node contracts/scripts/besu-bootstrap.mjs register-member bob
```

**What this establishes:** Each member is onboarded through a real `2-of-3`
`organizationSafe.execTransaction` call accompanied by the member's own EIP-712
`MemberKeyProof` (cryptographic proof of possession of their `secp256k1`
signing key and `X25519` encryption public key). Dev keys are stored with mode
`0600` in git-ignored `contracts/secrets/besu-dev-member*.json`.

---

## 4. Start Indexer & Gateway (Least-Privilege Runtime)

*(If Terminal 1 and Terminal 2 are already running from earlier, skip straight to Section 5.)*

### `[Terminal 1 — Indexer]` Start the Event Indexer (`rrfs_indexer`)

```shell
set -a && . ./.env && set +a
eval "$(node -e '
const d = JSON.parse(require("fs").readFileSync("contracts/ignition/deployments/chain-1337/deployed_addresses.json","utf8"));
const s = JSON.parse(require("fs").readFileSync("contracts/ignition/deployments/chain-1337/bootstrap-state.json","utf8"));
console.log(`export CONTRACT_TIMELOCK_ADDRESS=${d["RrdsDeployment#RrdsTimelockController"]}`);
console.log(`export CONTRACT_ACCESS_GOVERNANCE_ADDRESS=${d["RrdsDeployment#AccessGovernance"]}`);
console.log(`export CONTRACT_FILE_REGISTRY_ADDRESS=${d["RrdsDeployment#FileRegistry"]}`);
console.log(`export INDEXER_START_BLOCK=${s.contracts?.timelock?.blockNumber ?? 0}`);
')"
export RRDS_ENV=development
export BESU_RPC_URL=http://127.0.0.1:8545
export BESU_CHAIN_ID=1337
export INDEXER_BATCH_SIZE=1000
export FINALITY_CHECK_INTERVAL=1
export DATABASE_URL="postgres://rrfs_indexer:${RRFS_INDEXER_PASSWORD}@127.0.0.1:5432/${POSTGRES_DB}"
export DATABASE_MIGRATION_MODE=verify

./target/debug/indexer
```

*(Leave Terminal 1 running. If an older checkpoint mismatch ever appears after a
prior chain/DB change, start once with `./target/debug/indexer --reindex-from-chain`
— this safely rebuilds derived projections without touching `gateway_audit_events`.)*

**What this establishes:** The indexer connects with `rrfs_indexer` (zero access
to `gateway_*` tables) and `DATABASE_MIGRATION_MODE=verify`, polling finalized
Besu logs into rebuildable informational PostgreSQL projections.

### `[Terminal 2 — Gateway]` Start the Organization Gateway (`rrfs_gateway`)

```shell
set -a && . ./.env && set +a
eval "$(node -e '
const d = JSON.parse(require("fs").readFileSync("contracts/ignition/deployments/chain-1337/deployed_addresses.json","utf8"));
const a = JSON.parse(require("fs").readFileSync("contracts/secrets/besu-dev-accounts.json","utf8"));
console.log(`export CONTRACT_ACCESS_GOVERNANCE_ADDRESS=${d["RrdsDeployment#AccessGovernance"]}`);
console.log(`export CONTRACT_FILE_REGISTRY_ADDRESS=${d["RrdsDeployment#FileRegistry"]}`);
console.log(`export GATEWAY_RELAYER_UNSAFE_DEV_KEY=${a.accounts.relayer.privateKey}`);
')"
export RRDS_ENV=development
export BESU_RPC_URL=http://127.0.0.1:8545
export BESU_CHAIN_ID=1337
export GATEWAY_BIND=127.0.0.1:8080
export GATEWAY_AUDIENCE=rrds-local
export DATABASE_URL="postgres://rrfs_gateway:${RRFS_GATEWAY_PASSWORD}@127.0.0.1:5432/${POSTGRES_DB}"
export DATABASE_MIGRATION_MODE=verify
export GATEWAY_ALLOW_UNSAFE_DEV_RELAYER=true
export IPFS_API_URLS="http://127.0.0.1:15001,http://127.0.0.1:15002"
export IPFS_CLUSTER_API_URL="http://127.0.0.1:9094"
export IPFS_CLUSTER_ADMIN_URL="http://127.0.0.1:9094"
export IPFS_CLUSTER_USERNAME="rrfs-admin"
export IPFS_CLUSTER_PASSWORD_FILE="infra/ipfs-cluster/secrets/cluster-api-password"
export MIN_PIN_REPLICAS=2

./target/debug/gateway
```

Wait for `gateway listening on 127.0.0.1:8080` and leave Terminal 2 open so the
audience can observe structured JSON HTTP logs (`requestId`, `status`,
`latencyMs`) in real time.

**What this establishes:** The gateway starts with `rrfs_gateway` (read-only on
projections, append-only on `gateway_audit_events`), `DATABASE_MIGRATION_MODE=verify`,
multi-budget PostgreSQL rate limiting, `PendingTransactionReconciler`,
`OrphanBlobCleaner`, and `StorageHealthMonitor`.

---

## 5. User Commands, Indexing, Downloading, & Ransomware Recovery

### 5.1 Configure Alice's Endpoint, Inspect Identity, & Authenticate (EIP-712 Login)

**`[Terminal 3 — Alice & Admin/Safe]`**
```shell
eval "$(node -e '
const d = JSON.parse(require("fs").readFileSync("contracts/ignition/deployments/chain-1337/deployed_addresses.json","utf8"));
const m = JSON.parse(require("fs").readFileSync("contracts/secrets/besu-dev-member.json","utf8"));
const b = JSON.parse(require("fs").readFileSync("contracts/secrets/besu-dev-member-bob.json","utf8"));
console.log(`export CONTRACT_ACCESS_GOVERNANCE_ADDRESS=${d["RrdsDeployment#AccessGovernance"]}`);
console.log(`export CONTRACT_FILE_REGISTRY_ADDRESS=${d["RrdsDeployment#FileRegistry"]}`);
console.log(`export RRDS_DEV_MEMBER_ID=${m.memberId}`);
console.log(`export RRDS_DEV_SIGNING_KEY=${m.signingPrivateKey}`);
console.log(`export RRDS_DEV_ENCRYPTION_SEED=${m.encryptionSeed}`);
console.log(`export RRDS_DEV_SIGNING_KEY_VERSION=${m.signingKeyVersion}`);
console.log(`export RRDS_DEV_ENCRYPTION_KEY_VERSION=${m.encryptionKeyVersion}`);
console.log(`export BOB_MEMBER_ID=${b.memberId}`);
')"
export GATEWAY_URL=http://127.0.0.1:8080
export GATEWAY_AUDIENCE=rrds-local
export BESU_CHAIN_ID=1337
export RRDS_ALLOW_UNSAFE_DEV_CUSTODY=true
export RRDS_SESSION_FILE=/tmp/rrds-alice.session

./target/debug/cli health
./target/debug/cli identity "$RRDS_DEV_MEMBER_ID"
./target/debug/cli login --session-file "$RRDS_SESSION_FILE"
./target/debug/cli whoami
```

> **Session TTL Tip:** Bearer sessions expire automatically after **15 minutes**
> (`GATEWAY_SESSION_TTL_SECONDS=900`). If Alice or Bob ever gets `operation is not authorized`
> after a pause in Q&A, simply re-run `./target/debug/cli login --session-file "$RRDS_SESSION_FILE"`.

**What this establishes:**
- `identity` queries `AccessGovernance` directly via pinned Besu `eth_call` (proving identity/key resolution never trusts the indexer).
- `login` executes the one-time EIP-712 `LoginChallenge` handshake (replays blocked atomically in PostgreSQL), stores only `keccak256(token)` server-side, writes the bearer token to `/tmp/rrds-alice.session` with mode `0600`, and records an `auth.session` audit entry.

### 5.2 Safe-Governed Nested Folders, Client-Side Encrypted Upload (V1), & 2-Peer Pin Proof

**`[Terminal 3 — Alice & Admin/Safe]`**
```shell
# Create a root folder ("Finance") and nested child folder ("Q4") via 2-of-3 organizationSafe
FOLDER_OUT="$(node contracts/scripts/besu-bootstrap.mjs create-folder "Finance")"
echo "$FOLDER_OUT"
FINANCE_FOLDER_ID="$(printf '%s\n' "$FOLDER_OUT" | sed -n 's/.*folderId:[[:space:]]*\(0x[0-9a-f]\{64\}\).*/\1/p')"

CHILD_OUT="$(node contracts/scripts/besu-bootstrap.mjs create-folder "Q4" "$FINANCE_FOLDER_ID")"
echo "$CHILD_OUT"
Q4_FOLDER_ID="$(printf '%s\n' "$CHILD_OUT" | sed -n 's/.*folderId:[[:space:]]*\(0x[0-9a-f]\{64\}\).*/\1/p')"

# Create clean V1 payload and encrypt/pin/commit via Alice's CLI
DEMO_DIR="$(mktemp -d /tmp/rrds-walkthrough.XXXXXX)"
printf 'Confidential Q4 financial ledger — clean V1 (%s)\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$DEMO_DIR/ledger-v1.txt"

UPLOAD_OUT="$(./target/debug/cli upload "$DEMO_DIR/ledger-v1.txt" --name "q4-ledger.txt" --folder "$Q4_FOLDER_ID")"
echo "$UPLOAD_OUT"

FILE_ID="$(printf '%s\n' "$UPLOAD_OUT" | sed -n 's/.*fileId=\(0x[0-9a-f]\{64\}\).*/\1/p')"
CONTENT_CID="$(printf '%s\n' "$UPLOAD_OUT" | sed -n 's/.*contentCid=\([^ ]*\).*/\1/p')"
TX_HASH="$(printf '%s\n' "$UPLOAD_OUT" | sed -n 's/.*tx=\(0x[0-9a-f]\{64\}\).*/\1/p')"

# Print copy-paste line for Terminal 4 (Bob) later:
printf '\n>>> Copy for Terminal 4 (Bob): export FILE_ID=%s\n\n' "$FILE_ID"
```

Now verify 2-peer Cluster pinning and persistent relayed-transaction
reconciliation:

**`[Terminal 3 — Alice & Admin/Safe]`**
```shell
# 1. Confirm both IPFS Cluster peers hold the pinned encrypted content CID
docker compose --env-file .env -f infra/compose.yaml exec -T cluster1 sh -ec '
  pw=$(cat /run/secrets/cluster-api-password)
  ipfs-cluster-ctl --host /ip4/127.0.0.1/tcp/9094 --basic-auth "rrfs-admin:$pw" --force-http status "$1"
' sh "$CONTENT_CID"

# 2. Confirm persistent transaction reconciliation via authenticated gateway API
curl -sS -H "Authorization: Bearer $(cat "$RRDS_SESSION_FILE")" \
  "$GATEWAY_URL/v1/transactions/$TX_HASH" && echo
```

**What this establishes:**
1. **Zero plaintext leaves the endpoint:** `cli upload` generates a fresh 256-bit DEK, encrypts with AES-256-GCM (1 MiB chunks, context-bound AAD), wraps the DEK for Alice via RFC 9180 HPKE (`X25519`), and stages only ciphertext packages (`RRDSPKG1`).
2. **Pin-before-commit quorum:** Gateway verifies Alice's active on-chain identity, pins both `contentCid` and `envelopeSetCid` across `2` distinct Cluster peers (`contentReplicas=2 envelopeReplicas=2`), and **only then** relays Alice's EIP-712 `VersionAppend` to `FileRegistry.createFile`.
3. **Crash-safe reconciliation:** `GET /v1/transactions/$TX_HASH` proves the relayed tx receipt is durably tracked in `gateway_relayed_transactions` (and returns `404` to any other member).

### 5.3 Verify Indexing (`ls`, Nested Folders, & `history`)

Wait ~1–2 seconds for Terminal 1's poll tick, then browse indexed projections:

**`[Terminal 3 — Alice & Admin/Safe]`**
```shell
./target/debug/cli ls
./target/debug/cli ls --folder "$FINANCE_FOLDER_ID"
./target/debug/cli ls --folder "$Q4_FOLDER_ID"
./target/debug/cli history "$FILE_ID"
```

**What this establishes:** Demonstrates that `services/indexer` automatically
ingested `FolderCreated`, `FileCreated`, `VersionAppended`, and
`EnvelopeSetInitialized` into PostgreSQL. Point out `authoritative=false` on
`ls` — proving PostgreSQL is strictly informational and never makes access
decisions.

### 5.4 Zero-Write Authorized Download & Byte-for-Byte Verification (V1)

**`[Terminal 3 — Alice & Admin/Safe]`**
```shell
./target/debug/cli download "$FILE_ID" 1 "$DEMO_DIR/downloaded-v1.txt"
cmp -s "$DEMO_DIR/ledger-v1.txt" "$DEMO_DIR/downloaded-v1.txt" && echo "V1 plaintext verified byte-for-byte"
```

**What this establishes:** Routine reads submit **zero blockchain transactions**.
The client signs an EIP-712 `AccessLookup`, gateway checks live Besu ACLs and
commits a fail-closed PostgreSQL audit row before streaming CARv1 ciphertext,
the client verifies every SHA-256 CID and `manifestHash` **before** unwrapping
the DEK, runs the advisory post-decryption scanner (`scan=clean`), and writes
the verified file atomically (`0600` temp + `fsync` + `rename`).

### 5.5 Ransomware Simulation (EICAR V2), Advisory Scanner Warning, & Append-Only Recovery (V3)

**`[Terminal 3 — Alice & Admin/Safe]`**
```shell
# 1. Simulate ransomware / malware overwriting V1 with corrupted V2 (includes harmless EICAR test vector)
printf 'RANSOMWARE_ENCRYPTED_GARBAGE_V2\nX5O!P%%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*\n' > "$DEMO_DIR/ledger-v2-corrupted.txt"
./target/debug/cli modify "$FILE_ID" "$DEMO_DIR/ledger-v2-corrupted.txt"
./target/debug/cli history "$FILE_ID"

# 2. Download V2 -> advisory post-decryption scanner flags risk WITHOUT blocking open!
./target/debug/cli download "$FILE_ID" 2 "$DEMO_DIR/downloaded-v2-flagged.txt"

# 3. Historical access guard: V1 (< head V2) MUST fail closed before explicit Safe grant
./target/debug/cli restore "$FILE_ID" 1 || echo "Confirmed: historical V1 restore denied before Safe grant"

# 4. 2-of-3 organizationSafe grants Alice version-scoped historical Read on V1
node contracts/scripts/besu-bootstrap.mjs grant-historical-read "$FILE_ID" 1 "$RRDS_DEV_MEMBER_ID" "demo-hist-v1"

# 5. Execute append-only recovery (V1 -> brand-new head V3 under a fresh DEK)
./target/debug/cli restore "$FILE_ID" 1
./target/debug/cli history "$FILE_ID"
./target/debug/cli download "$FILE_ID" 3 "$DEMO_DIR/recovered-v3.txt"
cmp -s "$DEMO_DIR/ledger-v1.txt" "$DEMO_DIR/recovered-v3.txt" && echo "V3 recovery matches clean V1 byte-for-byte"
```

**What this establishes:**
- **Advisory post-decryption scanning:** Downloading V2 prints `scan=flagged` and a prominent `WARNING: ... eicar_test_signature_detected` alert notifying the user of risk while still saving the file.
- **Historical isolation:** Once V2 is head, old version V1 is locked until `2-of-3` `organizationSafe` executes `setHistoricalReadAccess`.
- **Immutable append-only recovery:** Ransomware V2 is **never deleted** (preserved for forensic audit); V3 is a brand-new version encrypted with a fresh DEK, linked to V2 as parent, matching clean V1 byte-for-byte (`scan=clean`), and audited distinctly as `file.version_restore` (`restoredFromVersion=1`).

---

## 6. Safe-Governed ACLs, Zero-Re-Encryption Sharing, & Revocation

This section proves **separation of governance from cryptography**: only
`2-of-3` `organizationSafe` can mutate ACLs, while an authorized reader (Alice)
can wrap the DEK for Bob (`cli share`) without re-encrypting the file and
without being able to grant ACLs.

### 6.1 Negative Check — Bob Denied Before Safe Read ACL

**`[Terminal 4 — Bob]`** *(Paste the actual `export FILE_ID=0x...` printed in Section 5.2!)*
```shell
eval "$(node -e '
const d = JSON.parse(require("fs").readFileSync("contracts/ignition/deployments/chain-1337/deployed_addresses.json","utf8"));
const m = JSON.parse(require("fs").readFileSync("contracts/secrets/besu-dev-member-bob.json","utf8"));
console.log(`export CONTRACT_ACCESS_GOVERNANCE_ADDRESS=${d["RrdsDeployment#AccessGovernance"]}`);
console.log(`export CONTRACT_FILE_REGISTRY_ADDRESS=${d["RrdsDeployment#FileRegistry"]}`);
console.log(`export RRDS_DEV_MEMBER_ID=${m.memberId}`);
console.log(`export RRDS_DEV_SIGNING_KEY=${m.signingPrivateKey}`);
console.log(`export RRDS_DEV_ENCRYPTION_SEED=${m.encryptionSeed}`);
console.log(`export RRDS_DEV_SIGNING_KEY_VERSION=${m.signingKeyVersion}`);
console.log(`export RRDS_DEV_ENCRYPTION_KEY_VERSION=${m.encryptionKeyVersion}`);
')"
export GATEWAY_URL=http://127.0.0.1:8080
export GATEWAY_AUDIENCE=rrds-local
export BESU_CHAIN_ID=1337
export RRDS_ALLOW_UNSAFE_DEV_CUSTODY=true
export RRDS_SESSION_FILE=/tmp/rrds-bob.session
export FILE_ID=<paste actual 0x... FILE_ID from Terminal 3>

./target/debug/cli login --session-file "$RRDS_SESSION_FILE"

# Expected to fail closed (Bob lacks on-chain Read ACL)
./target/debug/cli download "$FILE_ID" 3 /tmp/bob-denied.bin \
  || echo "Confirmed: Bob denied without Safe Read ACL"
```

**What this establishes:** Authenticating as an active organization member does
**not** grant file access; live Besu `hasReadAccess` fails closed (`401`).

### 6.2 Safe Read ACL Grant + Alice's Zero-Re-Encryption Share (`cli share`)

**`[Terminal 3 — Alice & Admin/Safe]`** *(Both `$FILE_ID` and `$BOB_MEMBER_ID` are already set here!)*
```shell
# 1. Governance plane: 2-of-3 organizationSafe grants Bob file-level Read ACL
node contracts/scripts/besu-bootstrap.mjs grant-read "$FILE_ID" "$BOB_MEMBER_ID" "demo-grant-bob-read"

# 2. Cryptographic plane: Alice wraps V3's DEK for Bob without re-encrypting ciphertext
./target/debug/cli share "$FILE_ID" 3 "$BOB_MEMBER_ID"
./target/debug/cli history "$FILE_ID"
```

**What this establishes:** Look at `history` for `v3`: `contentCid` is
**completely unchanged**, while `envCid` advanced to **`(rev 2)`** (emitting
`EnvelopeSetUpdated` on Besu without mutating any ACL mapping).

### 6.3 Bob Downloads & Decrypts Shared V3 Byte-for-Byte

**`[Terminal 4 — Bob]`**
```shell
./target/debug/cli download "$FILE_ID" 3 /tmp/bob-v3.txt
cat /tmp/bob-v3.txt
```

**`[Terminal 3 — Alice & Admin/Safe]`**
```shell
cmp -s "$DEMO_DIR/ledger-v1.txt" /tmp/bob-v3.txt && echo "Bob decrypted shared V3 byte-for-byte"
```

**What this establishes:** Bob independently passed all three decryption gates:
live Besu Read ACL, fail-closed PostgreSQL audit commit, and HPKE unwrap using
Bob's own X25519 key.

### 6.4 Safe Revocation, Immediate Denial, & Forward Key Isolation (V4)

**`[Terminal 3 — Alice & Admin/Safe]`**
```shell
# Revoke Bob's Read ACL via 2-of-3 organizationSafe
node contracts/scripts/besu-bootstrap.mjs revoke-read "$FILE_ID" "$BOB_MEMBER_ID" "demo-revoke-bob-read"
```

**`[Terminal 4 — Bob]`**
```shell
# Expected to fail immediately (live Besu ACL returns false & invalidates historical epochs)
./target/debug/cli download "$FILE_ID" 3 /tmp/bob-revoked.txt \
  || echo "Confirmed: Bob denied immediately after Safe revocation"
```

**`[Terminal 3 — Alice & Admin/Safe]`**
```shell
# Forward cryptographic isolation: upload V4 under a brand-new DEK excluding Bob
printf 'Post-revocation V4 update — Bob excluded\n' > "$DEMO_DIR/ledger-v4.txt"
./target/debug/cli modify "$FILE_ID" "$DEMO_DIR/ledger-v4.txt"
```

*(Transparently note the cryptographic boundary: revocation blocks all future
gateway/on-chain access and excludes Bob from V4's fresh DEK, while no system
can erase plaintext Bob already decrypted before revocation.)*

### 6.5 Explicit Session Revocation (`cli logout`)

**`[Terminal 3 — Alice & Admin/Safe]`**
```shell
./target/debug/cli logout --session-file "$RRDS_SESSION_FILE"
./target/debug/cli whoami || echo "Confirmed: bearer session revoked immediately server-side"
```

**What this establishes:** Unlike stateless JWTs, `DELETE /v1/auth/session`
sets `revoked_at` in PostgreSQL and appends `auth.session.revoke`, invalidating
the token instantaneously across all gateway replicas.

---

## 7. Dual-Plane Auditing & Deterministic Indexer Rebuild

### 7.1 Off-Chain Hash-Chained Audit Trail (`cli audit` & PostgreSQL Triggers)

**`[Terminal 3 — Alice & Admin/Safe]`**
```shell
# Re-authenticate Alice after 6.5 logout
./target/debug/cli login --session-file "$RRDS_SESSION_FILE"

# Query Alice's self-audited off-chain trail (appends an `audit.query` row first)
./target/debug/cli audit --limit 20
./target/debug/cli audit --action file.version_restore --limit 10

# Inspect the Keccak-256 hash chain directly in PostgreSQL
set -a && . ./.env && set +a
docker compose --env-file .env -f infra/compose.yaml exec -T postgres \
  psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "
SELECT sequence,
       record->>'action' AS action,
       record->>'outcome' AS outcome,
       (record->>'block_number')::bigint AS block_number,
       resource_id,
       resource_version,
       left(encode(previous_hash, 'hex'), 12) AS prev_hash,
       left(encode(record_hash, 'hex'), 12) AS rec_hash
FROM rrfs.gateway_audit_events
ORDER BY sequence DESC
LIMIT 12;
"

# Prove append-only enforcement: DELETE as rrfs_gateway MUST fail
docker compose --env-file .env -f infra/compose.yaml exec -T \
  -e PGPASSWORD="$RRFS_GATEWAY_PASSWORD" postgres \
  psql -U rrfs_gateway -d "$POSTGRES_DB" \
  -c "DELETE FROM rrfs.gateway_audit_events WHERE sequence = 1;" \
  || echo "Confirmed: gateway_audit_events is strictly append-only (RBAC + triggers)"
```

**What this establishes:** Every routine read, login, failure, and recovery is
chained (`prev_hash` == preceding row's `rec_hash`), and even a compromised
gateway (`rrfs_gateway`) cannot delete, update, or truncate audit history.

### 7.2 On-Chain Contract & Governance Event Audit

**`[Terminal 3 — Alice & Admin/Safe]`**
```shell
docker compose --env-file .env -f infra/compose.yaml exec -T postgres \
  psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "
SELECT block_number,
       log_index,
       event_name,
       contract_address,
       left(transaction_hash, 14) AS tx
FROM rrfs.indexed_contract_events
WHERE chain_id = 1337
ORDER BY block_number DESC, log_index DESC
LIMIT 25;
"
```

**What this establishes:** Shows the complete immutable Besu event trail
(`RoleGranted`, `CallScheduled`, `CallExecuted`, `OrganizationRegistered`,
`MemberRegistered`, `FolderCreated`, `FileCreated`, `VersionAppended`,
`CurrentHeadAdvanced`, `EnvelopeSetInitialized`, `HistoricalReadAccessGranted`,
`ReadAccessGranted`, `EnvelopeSetUpdated`, `ReadAccessRevoked`).

### 7.3 Deterministic Projection Rebuild & Final Governance Check *(Optional Closer)*

In **`[Terminal 1 — Indexer]`**, press `Ctrl+C` to stop the running indexer,
then run (in the **same Terminal 1**, where `rrfs_indexer`'s `DATABASE_URL` and
`INDEXER_START_BLOCK` are exported):

**`[Terminal 1 — Indexer]`**
```shell
./target/debug/indexer --rebuild-projections
```

*(Expected log: `rebuilt indexer projections from persisted finalized events`,
then resumes polling cleanly. If a stale checkpoint ever existed from an older
chain, run `./target/debug/indexer --reindex-from-chain` instead.)*

**`[Terminal 3 — Alice & Admin/Safe]`**
```shell
node contracts/scripts/besu-bootstrap.mjs status
```

**What this establishes:** Proves PostgreSQL read projections can be wiped and
deterministically reconstructed from finalized Besu events with zero impact on
`gateway_audit_events`.

---

## 8. Automated Full-Stack Verification Suites (Backup / Sign-Off)

For automated verification or a 45-second one-command Q&A proof (see
[`tests/README.md`](tests/README.md) for the complete catalog):

1. **Zero-mock 10-stage full-stack live E2E** (spawns real `cli`, `gateway` as
   `rrfs_gateway`, and `indexer` as `rrfs_indexer` against live Besu + `2-of-3`
   Safe + 2-peer Cluster + PostgreSQL `rrfs_indexer_test`, never touching
   `rrfs_dev`):
   ```shell
   node contracts/scripts/verify-full-stack-e2e.mjs
   ```
2. **All 18 live Rust integration tests** (4-role PostgreSQL RBAC, zero-mock
   Postgres+Besu+IPFS login challenge & `429` rate-limiting, live Besu
   governance indexing, dual-node Cluster failover, CLI→Gateway→Cluster E2E):
   ```shell
   set -a && . ./.env && set +a
   DATABASE_URL="${DATABASE_URL%/*}/rrfs_indexer_test" \
   DATABASE_GATEWAY_URL="postgres://rrfs_gateway:${RRFS_GATEWAY_PASSWORD}@127.0.0.1:5432/rrfs_indexer_test" \
   DATABASE_INDEXER_URL="postgres://rrfs_indexer:${RRFS_INDEXER_PASSWORD}@127.0.0.1:5432/rrfs_indexer_test" \
   CONTRACT_TIMELOCK_ADDRESS=0x5a51c4bd51709838764c185b490221855e37e64d \
   CONTRACT_ACCESS_GOVERNANCE_ADDRESS=0x04ec7bde5732ca6c5e04709641c53a564e1c5472 \
   CONTRACT_FILE_REGISTRY_ADDRESS=0xeae1730d50eb47b7573c682afa2ee4995ba1968d \
     cargo test -p metadata-store -p chain-adapter -p ipfs-adapter -p indexer -p gateway -p rrds-tests \
       --locked --offline -- --ignored --test-threads=1
   ```
3. **Offline Rust workspace (`155` tests) & Hardhat Safe/contract suite (`37` tests):**
   ```shell
   cargo test --workspace --all-targets --locked --offline
   pnpm --dir contracts exec hardhat test
   ```
