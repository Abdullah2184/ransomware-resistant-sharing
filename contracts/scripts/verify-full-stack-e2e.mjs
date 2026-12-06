#!/usr/bin/env node
/**
 * Full-stack zero-mock E2E verification harness for RRDS MVP.
 *
 * Exercises ALL FOUR live domains simultaneously with real processes and zero mocks:
 *   1. Real compiled `target/debug/cli` user endpoint
 *   2. Real compiled `target/debug/gateway` (as least-privilege `rrfs_gateway`)
 *   3. Real compiled `target/debug/indexer` (as least-privilege `rrfs_indexer`)
 *   4. Live 4-validator + 1-RPC Hyperledger Besu QBFT (`127.0.0.1:8545`, Safe v1.4.1 `2-of-3`)
 *   5. Live 2-peer Kubo + IPFS Cluster (`127.0.0.1:15001/15002`, `127.0.0.1:9094`)
 *   6. Live PostgreSQL 18.6 (`rrfs_indexer_test` — NEVER touches `rrfs_dev`)
 *
 * Never echoes secrets or `.env` values. Cleans up temporary files, test processes,
 * and temporary IPFS Cluster pins on exit.
 */

import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  createPublicClient,
  createWalletClient,
  defineChain,
  encodeFunctionData,
  http,
  keccak256,
  stringToBytes,
} from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";

import { execSafeTransaction, loadSafeArtifact } from "./safe-helpers.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const contractsDir = path.resolve(__dirname, "..");
const repoRoot = path.resolve(contractsDir, "..");

const RPC_URL = process.env.BESU_RPC_URL ?? "http://127.0.0.1:8545";
const CHAIN_ID = Number(process.env.BESU_CHAIN_ID ?? "1337");
const TEST_DB_NAME = "rrfs_indexer_test";
const TEST_GATEWAY_BIND = "127.0.0.1:18080";
const TEST_GATEWAY_URL = `http://${TEST_GATEWAY_BIND}`;
const ZERO_BYTES32 = `0x${"00".repeat(32)}`;
const DEMO_ORG_ID = keccak256(stringToBytes("rrds-dev-org-1"));

const besuChain = defineChain({
  id: CHAIN_ID,
  name: "Besu QBFT Local",
  nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
  rpcUrls: { default: { http: [RPC_URL] } },
});

function loadDotEnvInMemory() {
  const envPath = path.join(repoRoot, ".env");
  const values = {};
  if (!fs.existsSync(envPath)) return values;
  for (const rawLine of fs.readFileSync(envPath, "utf8").split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq === -1) continue;
    const key = line.slice(0, eq).trim();
    let val = line.slice(eq + 1).trim();
    if (
      (val.startsWith('"') && val.endsWith('"')) ||
      (val.startsWith("'") && val.endsWith("'"))
    ) {
      val = val.slice(1, -1);
    }
    values[key] = val;
  }
  return values;
}

function loadArtifact(contractPath, contractName) {
  const artifactFile = path.join(
    contractsDir,
    "artifacts",
    "contracts",
    contractPath,
    `${contractName}.json`
  );
  return JSON.parse(fs.readFileSync(artifactFile, "utf8"));
}

function deriveHpkeX25519PublicKeyHex(seedHex) {
  const seed = Buffer.from(seedHex.replace(/^0x/, ""), "hex");
  const kemSuite = Buffer.concat([Buffer.from("KEM"), Buffer.from([0x00, 0x20])]);
  const hmac = (k, d) => crypto.createHmac("sha256", k).update(d).digest();
  const extract = (salt, ikm) => hmac(salt.length ? salt : Buffer.alloc(32), ikm);
  const expand = (prk, info, L) => {
    let out = Buffer.alloc(0);
    let t = Buffer.alloc(0);
    for (let i = 1; out.length < L; i++) {
      t = hmac(prk, Buffer.concat([t, info, Buffer.from([i])]));
      out = Buffer.concat([out, t]);
    }
    return out.subarray(0, L);
  };
  const dkpPrk = extract(
    Buffer.alloc(0),
    Buffer.concat([Buffer.from("HPKE-v1"), kemSuite, Buffer.from("dkp_prk"), seed])
  );
  const sk = expand(
    dkpPrk,
    Buffer.concat([
      Buffer.from([0x00, 0x20]),
      Buffer.from("HPKE-v1"),
      kemSuite,
      Buffer.from("sk"),
    ]),
    32
  );
  const pkcs8Prefix = Buffer.from("302e020100300506032b656e04220420", "hex");
  const priv = crypto.createPrivateKey({
    key: Buffer.concat([pkcs8Prefix, sk]),
    format: "der",
    type: "pkcs8",
  });
  const pub = crypto
    .createPublicKey(priv)
    .export({ format: "der", type: "spki" })
    .subarray(-32);
  return `0x${pub.toString("hex")}`;
}

function sha256File(filePath) {
  return crypto.createHash("sha256").update(fs.readFileSync(filePath)).digest("hex");
}

function runCli(args, envOverrides) {
  return new Promise((resolve) => {
    const child = spawn(path.join(repoRoot, "target/debug/cli"), args, {
      cwd: repoRoot,
      env: { ...process.env, ...envOverrides },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => (stdout += d.toString()));
    child.stderr.on("data", (d) => (stderr += d.toString()));
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      resolve({ ok: false, status: -1, stdout, stderr: `${stderr}\n[runCli timeout]` });
    }, 60_000);
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({ ok: code === 0, status: code, stdout, stderr });
    });
  });
}

function psqlQuery(dotEnv, dbName, sql) {
  const res = spawnSync(
    "docker",
    [
      "exec",
      "-i",
      "rrfs-dev-postgres-1",
      "psql",
      "-v",
      "ON_ERROR_STOP=1",
      "-t",
      "-A",
      "-U",
      dotEnv.POSTGRES_USER ?? "rrfs_app",
      "-d",
      dbName,
      "-c",
      sql,
    ],
    { encoding: "utf8", timeout: 15_000 }
  );
  if (res.status !== 0) {
    throw new Error(`psql query failed: ${res.stderr}`);
  }
  return res.stdout.trim();
}

async function rpcCall(method, params = []) {
  const resp = await fetch(RPC_URL, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  assert.equal(resp.status, 200, `RPC ${method} HTTP status`);
  const body = await resp.json();
  if (body.error) throw new Error(`RPC ${method} error: ${JSON.stringify(body.error)}`);
  return body.result;
}

async function waitFor(fn, timeoutMs, label) {
  const start = Date.now();
  let lastErr;
  while (Date.now() - start < timeoutMs) {
    try {
      const val = await fn();
      if (val) return val;
    } catch (err) {
      lastErr = err;
    }
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error(`Timed out waiting for ${label}${lastErr ? `: ${lastErr.message}` : ""}`);
}

async function main() {
  const dotEnv = loadDotEnvInMemory();
  const clusterPassword = fs
    .readFileSync(path.join(repoRoot, "infra/ipfs-cluster/secrets/cluster-api-password"), "utf8")
    .trim();
  const clusterAuthHeader = `Basic ${Buffer.from(`rrfs-admin:${clusterPassword}`).toString("base64")}`;

  const deployed = JSON.parse(
    fs.readFileSync(
      path.join(contractsDir, "ignition/deployments", `chain-${CHAIN_ID}`, "deployed_addresses.json"),
      "utf8"
    )
  );
  const bootState = JSON.parse(
    fs.readFileSync(
      path.join(contractsDir, "ignition/deployments", `chain-${CHAIN_ID}`, "bootstrap-state.json"),
      "utf8"
    )
  );
  const devAccounts = JSON.parse(
    fs.readFileSync(path.join(contractsDir, "secrets/besu-dev-accounts.json"), "utf8")
  );
  const alice = JSON.parse(
    fs.readFileSync(path.join(contractsDir, "secrets/besu-dev-member.json"), "utf8")
  );

  const timelockAddr = deployed["RrdsDeployment#RrdsTimelockController"];
  const govAddr = deployed["RrdsDeployment#AccessGovernance"];
  const regAddr = deployed["RrdsDeployment#FileRegistry"];
  const deployStartBlock = bootState.contracts.timelock.blockNumber;

  const gwPass = dotEnv.RRFS_GATEWAY_PASSWORD;
  const idxPass = dotEnv.RRFS_INDEXER_PASSWORD;
  assert.ok(gwPass && idxPass, "RRFS_GATEWAY_PASSWORD and RRFS_INDEXER_PASSWORD must be in .env");

  const gatewayDbUrl = `postgres://rrfs_gateway:${encodeURIComponent(gwPass)}@127.0.0.1:5432/${TEST_DB_NAME}`;
  const indexerDbUrl = `postgres://rrfs_indexer:${encodeURIComponent(idxPass)}@127.0.0.1:5432/${TEST_DB_NAME}`;

  const publicClient = createPublicClient({ chain: besuChain, transport: http(RPC_URL) });
  const walletClient = createWalletClient({
    account: privateKeyToAccount(devAccounts.accounts.deployer.privateKey),
    chain: besuChain,
    transport: http(RPC_URL),
  });

  const govArt = loadArtifact("AccessGovernance.sol", "AccessGovernance");
  const regArt = loadArtifact("FileRegistry.sol", "FileRegistry");
  const safeArt = loadSafeArtifact("Safe.sol/Safe.json");

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "rrds-full-e2e-"));
  const pinnedTestCids = new Set();
  let indexerProc = null;
  let gatewayProc = null;
  const indexerLogs = [];
  const gatewayLogs = [];

  let failed = false;
  try {
    console.log("=== [1/10] Besu QBFT Node, Consensus, & Audited Safe v1.4.1 Validation ===");
    const chainIdHex = await rpcCall("eth_chainId");
    assert.equal(Number(chainIdHex), CHAIN_ID);
    const peerCount = Number(await rpcCall("net_peerCount"));
    assert.ok(peerCount >= 3, `expected >= 3 RPC peers, got ${peerCount}`);
    const validators = await rpcCall("qbft_getValidatorsByBlockNumber", ["latest"]);
    assert.equal(new Set(validators.map((v) => v.toLowerCase())).size, 4, "4 distinct QBFT validators");
    const blockA = Number(await rpcCall("eth_blockNumber"));
    await new Promise((r) => setTimeout(r, 2500));
    const blockB = Number(await rpcCall("eth_blockNumber"));
    assert.ok(blockB > blockA, `expected QBFT block to advance (${blockA} -> ${blockB})`);

    for (const [name, addr] of [
      ["consortiumSafe", bootState.consortiumSafeAddress],
      ["emergencySafe", bootState.emergencySafeAddress],
      ["organizationSafe", bootState.organizationSafeAddress],
    ]) {
      const thresh = await publicClient.readContract({
        address: addr,
        abi: safeArt.abi,
        functionName: "getThreshold",
      });
      assert.equal(thresh, 2n, `${name} must have 2-of-3 threshold`);
    }
    const orgAuth = await publicClient.readContract({
      address: govAddr,
      abi: govArt.abi,
      functionName: "organizationAuthority",
      args: [DEMO_ORG_ID],
    });
    assert.equal(orgAuth.toLowerCase(), bootState.organizationSafeAddress.toLowerCase());
    console.log(`  PASS: 4 QBFT validators sealing (${blockA}->${blockB}), 3x Safe v1.4.1 threshold=2, orgAuth verified.`);

    console.log("=== [2/10] Launch Least-Privilege Indexer (rrfs_indexer) & Gateway (rrfs_gateway) ===");
    const indexerEnv = {
      ...process.env,
      RRDS_ENV: "development",
      BESU_RPC_URL: RPC_URL,
      BESU_CHAIN_ID: String(CHAIN_ID),
      CONTRACT_TIMELOCK_ADDRESS: timelockAddr,
      CONTRACT_ACCESS_GOVERNANCE_ADDRESS: govAddr,
      CONTRACT_FILE_REGISTRY_ADDRESS: regAddr,
      INDEXER_START_BLOCK: String(deployStartBlock),
      INDEXER_BATCH_SIZE: "1000",
      FINALITY_CHECK_INTERVAL: "1",
      DATABASE_URL: indexerDbUrl,
      DATABASE_MIGRATION_MODE: "verify",
    };
    indexerProc = spawn(
      path.join(repoRoot, "target/debug/indexer"),
      ["--reindex-from-chain"],
      { cwd: repoRoot, env: indexerEnv, stdio: ["ignore", "pipe", "pipe"] }
    );
    indexerProc.stderr.on("data", (d) => indexerLogs.push(d.toString()));
    indexerProc.stdout.on("data", (d) => indexerLogs.push(d.toString()));

    const gatewayEnv = {
      ...process.env,
      RRDS_ENV: "development",
      BESU_RPC_URL: RPC_URL,
      BESU_CHAIN_ID: String(CHAIN_ID),
      CONTRACT_ACCESS_GOVERNANCE_ADDRESS: govAddr,
      CONTRACT_FILE_REGISTRY_ADDRESS: regAddr,
      GATEWAY_BIND: TEST_GATEWAY_BIND,
      GATEWAY_AUDIENCE: "rrds-e2e-full",
      DATABASE_URL: gatewayDbUrl,
      DATABASE_MIGRATION_MODE: "verify",
      GATEWAY_ALLOW_UNSAFE_DEV_RELAYER: "true",
      GATEWAY_RELAYER_UNSAFE_DEV_KEY: devAccounts.accounts.relayer.privateKey,
      IPFS_API_URLS: "http://127.0.0.1:15001,http://127.0.0.1:15002",
      IPFS_CLUSTER_API_URL: "http://127.0.0.1:9094",
      IPFS_CLUSTER_ADMIN_URL: "http://127.0.0.1:9094",
      IPFS_CLUSTER_USERNAME: "rrfs-admin",
      IPFS_CLUSTER_PASSWORD_FILE: path.join(repoRoot, "infra/ipfs-cluster/secrets/cluster-api-password"),
      MIN_PIN_REPLICAS: "2",
      GATEWAY_RATE_LIMIT_CAPACITY: "500",
      GATEWAY_MEMBER_RATE_LIMIT_CAPACITY: "500",
      GATEWAY_ORG_RATE_LIMIT_CAPACITY: "1000",
    };
    gatewayProc = spawn(path.join(repoRoot, "target/debug/gateway"), [], {
      cwd: repoRoot,
      env: gatewayEnv,
      stdio: ["ignore", "pipe", "pipe"],
    });
    gatewayProc.stderr.on("data", (d) => gatewayLogs.push(d.toString()));
    gatewayProc.stdout.on("data", (d) => gatewayLogs.push(d.toString()));

    await waitFor(async () => {
      const r = await fetch(`${TEST_GATEWAY_URL}/healthz`);
      return r.status === 200;
    }, 15_000, "gateway /healthz");

    await waitFor(async () => {
      const cp = psqlQuery(
        dotEnv,
        TEST_DB_NAME,
        `SELECT COALESCE(block_number, 0) FROM indexer_checkpoints WHERE chain_id = ${CHAIN_ID};`
      );
      return Number(cp || "0") >= blockB;
    }, 25_000, "indexer catch-up to live Besu head");
    console.log("  PASS: Least-privilege gateway & indexer running with DATABASE_MIGRATION_MODE=verify and synced.");

    console.log("=== [3/10] Safe-Governed Bob Enrollment & Nested Folder Hierarchy (Good + Bad Cases) ===");
    const runId = Date.now();
    const bobId = keccak256(stringToBytes(`e2e-bob-${runId}`));
    const bobSignKey = generatePrivateKey();
    const bobSignAccount = privateKeyToAccount(bobSignKey);
    const bobEncSeed = `0x${crypto.randomBytes(32).toString("hex")}`;
    const bobEncPub = deriveHpkeX25519PublicKeyHex(bobEncSeed);
    const bobDeadline = (await publicClient.getBlock({ blockTag: "latest" })).timestamp + 3600n;
    const bobProofNonce = `0x${crypto.randomBytes(32).toString("hex")}`;
    const bobProofSig = await bobSignAccount.signTypedData({
      domain: { name: "RRDS AccessGovernance", version: "1", chainId: CHAIN_ID, verifyingContract: govAddr },
      types: {
        MemberKeyProof: [
          { name: "memberId", type: "bytes32" },
          { name: "organizationId", type: "bytes32" },
          { name: "signingAddress", type: "address" },
          { name: "signingKeyVersion", type: "uint32" },
          { name: "encryptionKeyVersion", type: "uint32" },
          { name: "encryptionPublicKey", type: "bytes32" },
          { name: "operationNonce", type: "bytes32" },
          { name: "deadline", type: "uint256" },
        ],
      },
      primaryType: "MemberKeyProof",
      message: {
        memberId: bobId,
        organizationId: DEMO_ORG_ID,
        signingAddress: bobSignAccount.address,
        signingKeyVersion: 1,
        encryptionKeyVersion: 1,
        encryptionPublicKey: bobEncPub,
        operationNonce: bobProofNonce,
        deadline: bobDeadline,
      },
    });
    const regBobData = encodeFunctionData({
      abi: govArt.abi,
      functionName: "registerMember",
      args: [DEMO_ORG_ID, bobId, bobSignAccount.address, 1, 1, bobEncPub, bobProofNonce, bobDeadline, bobProofSig],
    });
    await execSafeTransaction({
      publicClient,
      walletClient,
      chainId: CHAIN_ID,
      safeAddress: bootState.organizationSafeAddress,
      ownerPrivateKeys: devAccounts.safeOwners.organization.map((o) => o.privateKey),
      to: govAddr,
      data: regBobData,
    });

    // BAD CASE: Direct EOA caller cannot createFolder (only 2-of-3 organizationSafe may).
    const rootFolderId = `0x${crypto.randomBytes(32).toString("hex")}`;
    const childFolderId = `0x${crypto.randomBytes(32).toString("hex")}`;
    let eoaFolderRejected = false;
    try {
      await walletClient.simulateContract({
        address: regAddr,
        abi: regArt.abi,
        functionName: "createFolder",
        args: [rootFolderId, DEMO_ORG_ID, ZERO_BYTES32, `E2E-Finance-${runId}`],
      });
    } catch {
      eoaFolderRejected = true;
    }
    assert.equal(eoaFolderRejected, true, "direct EOA createFolder must revert");

    // GOOD CASE: 2-of-3 organizationSafe creates root + nested child folder.
    await execSafeTransaction({
      publicClient,
      walletClient,
      chainId: CHAIN_ID,
      safeAddress: bootState.organizationSafeAddress,
      ownerPrivateKeys: devAccounts.safeOwners.organization.map((o) => o.privateKey),
      to: regAddr,
      data: encodeFunctionData({
        abi: regArt.abi,
        functionName: "createFolder",
        args: [rootFolderId, DEMO_ORG_ID, ZERO_BYTES32, `E2E-Finance-${runId}`],
      }),
    });
    const childFolderReceipt = await execSafeTransaction({
      publicClient,
      walletClient,
      chainId: CHAIN_ID,
      safeAddress: bootState.organizationSafeAddress,
      ownerPrivateKeys: devAccounts.safeOwners.organization.map((o) => o.privateKey),
      to: regAddr,
      data: encodeFunctionData({
        abi: regArt.abi,
        functionName: "createFolder",
        args: [childFolderId, DEMO_ORG_ID, rootFolderId, `E2E-Q4-${runId}`],
      }),
    });
    console.log(`  PASS: Bob enrolled & nested folders created via 2-of-3 organizationSafe (block ${childFolderReceipt.blockNumber}); direct EOA rejected.`);

    const baseCliEnv = {
      GATEWAY_URL: TEST_GATEWAY_URL,
      GATEWAY_AUDIENCE: "rrds-e2e-full",
      BESU_CHAIN_ID: String(CHAIN_ID),
      CONTRACT_ACCESS_GOVERNANCE_ADDRESS: govAddr,
      CONTRACT_FILE_REGISTRY_ADDRESS: regAddr,
      RRDS_ALLOW_UNSAFE_DEV_CUSTODY: "true",
      MIN_PIN_REPLICAS: "2",
    };
    const aliceSession = path.join(tmpDir, "alice.session");
    const bobSession = path.join(tmpDir, "bob.session");
    const aliceEnv = {
      ...baseCliEnv,
      RRDS_SESSION_FILE: aliceSession,
      RRDS_DEV_MEMBER_ID: alice.memberId,
      RRDS_DEV_SIGNING_KEY: alice.signingPrivateKey,
      RRDS_DEV_ENCRYPTION_SEED: alice.encryptionSeed,
      RRDS_DEV_SIGNING_KEY_VERSION: String(alice.signingKeyVersion),
      RRDS_DEV_ENCRYPTION_KEY_VERSION: String(alice.encryptionKeyVersion),
    };
    const bobEnv = {
      ...baseCliEnv,
      RRDS_SESSION_FILE: bobSession,
      RRDS_DEV_MEMBER_ID: bobId,
      RRDS_DEV_SIGNING_KEY: bobSignKey,
      RRDS_DEV_ENCRYPTION_SEED: bobEncSeed,
      RRDS_DEV_SIGNING_KEY_VERSION: "1",
      RRDS_DEV_ENCRYPTION_KEY_VERSION: "1",
    };

    console.log("=== [4/10] CLI Auth, Identity, & Production/Security Bad Cases ===");
    // BAD CASE: RRDS_ENV=production refuses dev custody.
    const prodGuard = await runCli(["login", "--session-file", path.join(tmpDir, "prod.session")], {
      ...aliceEnv,
      RRDS_ENV: "production",
    });
    assert.equal(prodGuard.ok, false, "CLI must refuse dev custody under RRDS_ENV=production");
    assert.match(prodGuard.stderr, /RRDS_ENV=production/);

    // BAD CASE: Forged bearer token rejected with 401.
    const forgedResp = await fetch(`${TEST_GATEWAY_URL}/v1/auth/session`, {
      headers: { Authorization: `Bearer 0x${"ab".repeat(32)}` },
    });
    assert.equal(forgedResp.status, 401, "forged bearer token must return 401");

    // GOOD CASE: Health, contract-backed identity, EIP-712 login (0600), whoami for Alice & Bob.
    assert.equal((await runCli(["health"], aliceEnv)).ok, true);
    const idOut = await runCli(["identity", bobId], aliceEnv);
    assert.equal(idOut.ok, true, idOut.stderr);
    assert.ok(idOut.stdout.includes("status: Active"));

    const aliceLogin = await runCli(["login", "--session-file", aliceSession], aliceEnv);
    assert.equal(aliceLogin.ok, true, aliceLogin.stderr);
    assert.equal(fs.statSync(aliceSession).mode & 0o777, 0o600, "session file must be 0600");
    assert.equal((await runCli(["whoami"], aliceEnv)).ok, true);

    const bobLogin = await runCli(["login", "--session-file", bobSession], bobEnv);
    assert.equal(bobLogin.ok, true, bobLogin.stderr);
    assert.equal((await runCli(["whoami"], bobEnv)).ok, true);

    // ZERO-MOCK LOGIN CHALLENGE & MULTI-BUDGET RATE-LIMIT VERIFICATION (real gateway + PostgreSQL + live Besu):
    // Launch a short-lived dedicated gateway instance (rrfs_gateway) with tight budgets so we prove
    // single-use challenge replay, tampered challenge rejection, wrong-signer invalid_sig_src:* 429
    // with victim isolation, member:* 429, and src:* 429 without throttling Stages 5-10.
    const probeBind = "127.0.0.1:18182";
    const probeUrl = `http://${probeBind}`;
    const probeAudience = `rrds-e2e-probe-${runId}`;
    psqlQuery(dotEnv, TEST_DB_NAME, "DELETE FROM gateway_rate_buckets;");
    const probeProc = spawn(path.join(repoRoot, "target/debug/gateway"), [], {
      cwd: repoRoot,
      env: {
        ...gatewayEnv,
        GATEWAY_BIND: probeBind,
        GATEWAY_AUDIENCE: probeAudience,
        GATEWAY_RATE_LIMIT_CAPACITY: "8",
        GATEWAY_RATE_LIMIT_REFILL_PER_SECOND: "0.01",
        GATEWAY_MEMBER_RATE_LIMIT_CAPACITY: "3",
        GATEWAY_MEMBER_RATE_LIMIT_REFILL_PER_SECOND: "0.01",
        GATEWAY_ORG_RATE_LIMIT_CAPACITY: "100",
        GATEWAY_INVALID_SIG_LIMIT_CAPACITY: "2",
        GATEWAY_INVALID_SIG_LIMIT_REFILL_PER_SECOND: "0.01",
      },
      stdio: ["ignore", "pipe", "pipe"],
    });
    const probeLogs = [];
    probeProc.stderr.on("data", (d) => probeLogs.push(d.toString()));
    try {
      await waitFor(async () => {
        const r = await fetch(`${probeUrl}/healthz`);
        return r.status === 200;
      }, 15_000, "probe gateway /healthz");

      const aliceAccount = privateKeyToAccount(alice.signingPrivateKey);
      const signLoginChallenge = async (account, ch) =>
        account.signTypedData({
          domain: {
            name: "RRDS Gateway",
            version: "1",
            chainId: CHAIN_ID,
            verifyingContract: govAddr,
          },
          types: {
            LoginChallenge: [
              { name: "memberId", type: "bytes32" },
              { name: "nonce", type: "bytes32" },
              { name: "issuedAt", type: "uint64" },
              { name: "expiresAt", type: "uint64" },
              { name: "audience", type: "string" },
              { name: "protocolVersion", type: "uint32" },
            ],
          },
          primaryType: "LoginChallenge",
          message: {
            memberId: ch.memberId,
            nonce: ch.nonce,
            issuedAt: BigInt(ch.issuedAt),
            expiresAt: BigInt(ch.expiresAt),
            audience: ch.audience,
            protocolVersion: ch.protocolVersion,
          },
        });

      // GOOD CASE: Real POST /v1/auth/challenge -> Alice EIP-712 sign -> POST /v1/auth/session -> 200.
      const ch1Resp = await fetch(`${probeUrl}/v1/auth/challenge`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ memberId: alice.memberId }),
      });
      assert.equal(ch1Resp.status, 200, "probe challenge 1 must succeed");
      const ch1 = await ch1Resp.json();
      assert.equal(ch1.audience, probeAudience);
      const aliceSig1 = await signLoginChallenge(aliceAccount, ch1);
      const sess1Resp = await fetch(`${probeUrl}/v1/auth/session`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ challenge: ch1, signature: aliceSig1 }),
      });
      assert.equal(sess1Resp.status, 200, "valid active-member EIP-712 login must succeed");
      const { token: probeAliceToken } = await sess1Resp.json();
      assert.ok(probeAliceToken);

      // BAD CASE: Single-use challenge replay -> 401 (atomic consumed_at in PostgreSQL).
      const replayResp = await fetch(`${probeUrl}/v1/auth/session`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ challenge: ch1, signature: aliceSig1 }),
      });
      assert.equal(replayResp.status, 401, "replayed login challenge must return 401");

      // BAD CASE: Tampered challenge audience -> 401.
      const tamperedResp = await fetch(`${probeUrl}/v1/auth/session`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          challenge: { ...ch1, audience: "wrong-audience" },
          signature: aliceSig1,
        }),
      });
      assert.equal(tamperedResp.status, 401, "tampered challenge audience must return 401");

      // BAD CASE: Wrong signer (Bob signs Alice's fresh challenge) -> 401 twice, then invalid_sig_src:* 429.
      const ch2Resp = await fetch(`${probeUrl}/v1/auth/challenge`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ memberId: alice.memberId }),
      });
      assert.equal(ch2Resp.status, 200);
      const ch2 = await ch2Resp.json();
      const bobSpoofSig = await signLoginChallenge(bobSignAccount, ch2);
      for (let i = 1; i <= 2; i += 1) {
        const spoofResp = await fetch(`${probeUrl}/v1/auth/session`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ challenge: ch2, signature: bobSpoofSig }),
        });
        assert.equal(spoofResp.status, 401, `wrong-signer attempt ${i} must return 401`);
      }
      const invalidSigThrottled = await fetch(`${probeUrl}/v1/auth/session`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ challenge: ch2, signature: bobSpoofSig }),
      });
      assert.equal(
        invalidSigThrottled.status,
        429,
        "3rd invalid signature must trigger invalid_sig_src:* 429 Too Many Requests"
      );

      // GOOD + BAD CASE (Victim isolation + member:* rate limit):
      // Despite invalid_sig_src:* exhaustion on Alice's memberId, Alice's valid session still succeeds
      // until her independent member:* budget (3) is exhausted -> 429 on the 4th call!
      psqlQuery(dotEnv, TEST_DB_NAME, "DELETE FROM gateway_rate_buckets WHERE bucket_key LIKE 'src:auth.session:%';");
      for (let i = 1; i <= 3; i += 1) {
        const okResp = await fetch(`${probeUrl}/v1/auth/session`, {
          headers: { Authorization: `Bearer ${probeAliceToken}` },
        });
        assert.equal(
          okResp.status,
          200,
          `Alice valid session call ${i} must succeed (victim not locked out by spoofed invalid sigs)`
        );
      }
      const memberThrottled = await fetch(`${probeUrl}/v1/auth/session`, {
        headers: { Authorization: `Bearer ${probeAliceToken}` },
      });
      assert.equal(
        memberThrottled.status,
        429,
        "4th authenticated call must trigger member:auth.session:* 429 Too Many Requests"
      );

      // BAD CASE: Source-IP bucket (src:auth.challenge:*, capacity=8, 2 already used -> 6 left) triggers 429.
      for (let i = 1; i <= 6; i += 1) {
        const r = await fetch(`${probeUrl}/v1/auth/challenge`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ memberId: alice.memberId }),
        });
        assert.equal(r.status, 200, `src challenge ${i} within budget must return 200`);
      }
      const srcThrottled = await fetch(`${probeUrl}/v1/auth/challenge`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ memberId: alice.memberId }),
      });
      assert.equal(
        srcThrottled.status,
        429,
        "exceeding src:auth.challenge:* budget must return 429 Too Many Requests"
      );
    } finally {
      probeProc.kill("SIGTERM");
      await new Promise((r) => setTimeout(r, 300));
      if (probeProc.exitCode === null) probeProc.kill("SIGKILL");
      // Clear probe gateway rate buckets so Stages 5-10 run on a clean slate.
      psqlQuery(dotEnv, TEST_DB_NAME, "DELETE FROM gateway_rate_buckets;");
    }

    console.log("  PASS: Production guard, forged token, challenge replay/tamper, invalid_sig/member/src 429 rate limits, and Alice & Bob EIP-712 logins verified.");

    console.log("=== [5/10] Multi-Chunk (1.15 MiB) Upload V1, 2-Peer Cluster Pin, Besu Commit, & Indexer Sync ===");
    const aliceToken = fs.readFileSync(aliceSession, "utf8").trim();
    const bobToken = fs.readFileSync(bobSession, "utf8").trim();

    // BAD CASE: Raw plaintext upload to /v1/blobs/content rejected before pinning.
    const plaintextResp = await fetch(`${TEST_GATEWAY_URL}/v1/blobs/content`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${aliceToken}`,
        "Content-Type": "application/octet-stream",
      },
      body: Buffer.from("RAW_UNENCRYPTED_PLAINTEXT_MUST_BE_REJECTED"),
    });
    assert.equal(plaintextResp.status, 400, "raw plaintext blob upload must return 400");

    // Prepare 1.15 MiB payload (> 1 MiB chunk boundary = 2 AES-256-GCM chunks) with recognizable sentinel.
    const v1Path = path.join(tmpDir, "ledger-v1.bin");
    const sentinel = Buffer.from("RRDS_CONFIDENTIAL_SENTINEL_MUST_NEVER_APPEAR_IN_IPFS_PLAINTEXT");
    const v1Payload = Buffer.concat([sentinel, crypto.randomBytes(1_205_862)]);
    fs.writeFileSync(v1Path, v1Payload);
    const v1Sha = sha256File(v1Path);

    // BAD CASE: MIN_PIN_REPLICAS=5 fails closed before any Besu tx.
    const badQuorum = await runCli(
      ["upload", v1Path, "--name", "impossible-quorum.bin", "--folder", childFolderId],
      { ...aliceEnv, MIN_PIN_REPLICAS: "5" }
    );
    assert.equal(badQuorum.ok, false, "MIN_PIN_REPLICAS=5 must fail closed");

    // GOOD CASE: Real multi-chunk upload V1 into nested child folder.
    const uploadV1 = await runCli(
      ["upload", v1Path, "--name", `e2e-ledger-${runId}.bin`, "--folder", childFolderId],
      aliceEnv
    );
    assert.equal(uploadV1.ok, true, `upload V1 failed: ${uploadV1.stderr}`);
    const fileId = uploadV1.stdout.match(/fileId=(0x[0-9a-f]{64})/)?.[1];
    const v1ContentCid = uploadV1.stdout.match(/contentCid=([^ ]+)/)?.[1];
    const v1EnvCid = uploadV1.stdout.match(/envelopeSetCid=([^ ]+)/)?.[1];
    const v1TxHash = uploadV1.stdout.match(/tx=(0x[0-9a-f]{64})/)?.[1];
    const v1Block = Number(uploadV1.stdout.match(/block=(\d+)/)?.[1]);
    assert.ok(fileId && v1ContentCid && v1EnvCid && v1TxHash && v1Block > 0, uploadV1.stdout);
    assert.ok(uploadV1.stdout.includes("contentReplicas=2 envelopeReplicas=2"), uploadV1.stdout);
    pinnedTestCids.add(v1ContentCid);
    pinnedTestCids.add(v1EnvCid);

    // Verify 2-peer Cluster pin quorum directly against IPFS Cluster API.
    for (const cid of [v1ContentCid, v1EnvCid]) {
      const pinResp = await fetch(`http://127.0.0.1:9094/pins/${cid}`, {
        headers: { Authorization: clusterAuthHeader },
      });
      assert.equal(pinResp.status, 200);
      const pinJson = await pinResp.json();
      const pinnedPeers = Object.entries(pinJson.peer_map).filter(([, v]) => v.status === "pinned");
      assert.equal(pinnedPeers.length, 2, `CID ${cid} must be pinned on 2 distinct Cluster peers`);
    }

    // Verify ciphertext opacity directly on Kubo (plaintext sentinel MUST NOT appear in CAR export).
    const carResp = await fetch(`http://127.0.0.1:15001/api/v0/dag/export?arg=${v1ContentCid}`, {
      method: "POST",
    });
    assert.equal(carResp.status, 200);
    const carBuf = Buffer.from(await carResp.arrayBuffer());
    assert.equal(carBuf.includes(sentinel), false, "plaintext sentinel MUST NEVER appear in Kubo ciphertext");

    // Verify persistent transaction reconciliation & cross-member isolation.
    const txAliceResp = await fetch(`${TEST_GATEWAY_URL}/v1/transactions/${v1TxHash}`, {
      headers: { Authorization: `Bearer ${aliceToken}` },
    });
    assert.equal(txAliceResp.status, 200);
    const txAliceJson = await txAliceResp.json();
    assert.equal(txAliceJson.status, "confirmed");
    assert.equal(txAliceJson.blockNumber, v1Block);

    const txBobResp = await fetch(`${TEST_GATEWAY_URL}/v1/transactions/${v1TxHash}`, {
      headers: { Authorization: `Bearer ${bobToken}` },
    });
    assert.equal(txBobResp.status, 404, "Bob must receive 404 probing Alice's tx hash");

    // Wait for live indexer to sync past V1 block and verify nested folder browsing.
    await waitFor(async () => {
      const cp = psqlQuery(
        dotEnv,
        TEST_DB_NAME,
        `SELECT COALESCE(block_number, 0) FROM indexer_checkpoints WHERE chain_id = ${CHAIN_ID};`
      );
      return Number(cp || "0") >= v1Block;
    }, 15_000, "indexer catch-up to V1 block");

    const lsRoot = await runCli(["ls"], aliceEnv);
    assert.equal(lsRoot.ok, true, lsRoot.stderr);
    assert.ok(lsRoot.stdout.includes("authoritative=false"));
    assert.ok(lsRoot.stdout.includes(rootFolderId), "root folder must appear in cli ls");

    const lsFinance = await runCli(["ls", "--folder", rootFolderId], aliceEnv);
    assert.equal(lsFinance.ok, true, lsFinance.stderr);
    assert.ok(lsFinance.stdout.includes(childFolderId), "child folder must appear under Finance");

    const lsQ4 = await runCli(["ls", "--folder", childFolderId], aliceEnv);
    assert.equal(lsQ4.ok, true, lsQ4.stderr);
    assert.ok(lsQ4.stdout.includes(fileId), "V1 file must appear inside Q4 folder");
    console.log(`  PASS: 1.15 MiB V1 pinned on 2 peers (ciphertext opaque), committed at block ${v1Block}, tx reconciled, nested folders indexed.`);

    console.log("=== [6/10] Authorized Download V1 (Byte-for-Byte Verification & Post-Decryption Clean Scan) ===");
    const outV1 = path.join(tmpDir, "down-v1.bin");
    const dlV1 = await runCli(["download", fileId, "1", outV1], aliceEnv);
    assert.equal(dlV1.ok, true, dlV1.stderr);
    assert.ok(dlV1.stdout.includes("scan=clean"), `expected clean post-decryption scan on V1: ${dlV1.stdout}`);
    assert.equal(sha256File(outV1), v1Sha, "downloaded V1 must match original 1.15 MiB SHA-256");
    console.log("  PASS: V1 downloaded, verified, decrypted, post-decryption scan=clean, and matched byte-for-byte.");

    console.log("=== [7/10] Corrupted/Suspicious V2 (Post-Decryption Flag) -> Historical Fail-Closed -> Safe Grant -> Append-Only Restore V3 ===");
    const v2Path = path.join(tmpDir, "corrupted-v2.bin");
    const eicarLine = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    fs.writeFileSync(v2Path, `SIMULATED_RANSOMWARE_CORRUPTED_V2\n${eicarLine}\n`);
    const v2Sha = sha256File(v2Path);
    const modV2 = await runCli(["modify", fileId, v2Path], aliceEnv);
    assert.equal(modV2.ok, true, modV2.stderr);
    pinnedTestCids.add(modV2.stdout.match(/contentCid=([^ ]+)/)[1]);
    pinnedTestCids.add(modV2.stdout.match(/envelopeSetCid=([^ ]+)/)[1]);

    // ADVISORY POST-DECRYPTION SCANNER CHECK: Downloading suspicious V2 MUST flag & warn the user
    // without disabling file opening (saved file still matches V2 SHA-256 byte-for-byte).
    const outV2 = path.join(tmpDir, "down-v2-flagged.bin");
    const dlV2 = await runCli(["download", fileId, "2", outV2], aliceEnv);
    assert.equal(dlV2.ok, true, `download of flagged file must NOT be blocked: ${dlV2.stderr}`);
    assert.ok(dlV2.stdout.includes("scan=flagged"), `expected scan=flagged on suspicious V2: ${dlV2.stdout}`);
    assert.ok(
      dlV2.stderr.includes("WARNING: Post-decryption malware scanner flagged") &&
        dlV2.stderr.includes("eicar_test_signature_detected"),
      `expected risk warning on stderr, got: ${dlV2.stderr}`
    );
    assert.equal(sha256File(outV2), v2Sha, "flagged V2 must still be saved intact so user can inspect/open it");

    // BAD CASES: Once V2 is head, V1 is historical — both download and restore MUST fail closed!
    const histDlDenied = await runCli(["download", fileId, "1", path.join(tmpDir, "denied-v1.bin")], aliceEnv);
    assert.equal(histDlDenied.ok, false, "historical V1 download must fail closed before explicit grant");
    const histRestoreDenied = await runCli(["restore", fileId, "1"], aliceEnv);
    assert.equal(histRestoreDenied.ok, false, "historical V1 restore must fail closed before explicit grant");

    // GOOD CASE: 2-of-3 organizationSafe grants Alice explicit historical Read on V1.
    await execSafeTransaction({
      publicClient,
      walletClient,
      chainId: CHAIN_ID,
      safeAddress: bootState.organizationSafeAddress,
      ownerPrivateKeys: devAccounts.safeOwners.organization.map((o) => o.privateKey),
      to: govAddr,
      data: encodeFunctionData({
        abi: govArt.abi,
        functionName: "setHistoricalReadAccess",
        args: [fileId, 1n, alice.memberId, true, keccak256(stringToBytes(`hist-v1-${runId}`))],
      }),
    });

    const restoreV3 = await runCli(["restore", fileId, "1"], aliceEnv);
    assert.equal(restoreV3.ok, true, `restore V1->V3 failed: ${restoreV3.stderr}`);
    assert.ok(restoreV3.stdout.includes("newVersion=3"), restoreV3.stdout);
    const v3ContentCid = restoreV3.stdout.match(/contentCid=([^ ]+)/)[1];
    const v3EnvCid = restoreV3.stdout.match(/envelopeSetCid=([^ ]+)/)[1];
    pinnedTestCids.add(v3ContentCid);
    pinnedTestCids.add(v3EnvCid);

    const outV3 = path.join(tmpDir, "down-v3.bin");
    const dlV3 = await runCli(["download", fileId, "3", outV3], aliceEnv);
    assert.equal(dlV3.ok, true, dlV3.stderr);
    assert.equal(sha256File(outV3), v1Sha, "restored V3 must match clean 1.15 MiB V1 byte-for-byte");
    console.log("  PASS: Historical fail-closed verified, Safe historical grant applied, append-only V3 restored & matched V1 byte-for-byte.");

    console.log("=== [8/10] Safe ACL Grant, Relayed Envelope Sharing (V3), & Recipient Bob Verification ===");
    // BAD CASE 1: Before Read ACL grant, Bob cannot download V3.
    const bobDeniedBeforeGrant = await runCli(["download", fileId, "3", path.join(tmpDir, "bob-no-acl.bin")], bobEnv);
    assert.equal(bobDeniedBeforeGrant.ok, false, "Bob download must fail before Read ACL grant");

    // BAD CASE 2: Unauthorized actor (Bob before Read ACL) cannot update envelope set.
    const bobUnauthorizedShare = await runCli(["share", fileId, "3", alice.memberId], bobEnv);
    assert.equal(bobUnauthorizedShare.ok, false, "unauthorized member must not update envelope set");

    // GOOD CASE + GOVERNANCE SEPARATION PROOF:
    // Authorized reader Alice executes member-signed `cli share` (adds Bob's HPKE envelope at revision=2
    // without re-encrypting ciphertext), which MUST NOT grant Bob on-chain Read ACL!
    const shareOut = await runCli(["share", fileId, "3", bobId], aliceEnv);
    assert.equal(shareOut.ok, true, `cli share failed: ${shareOut.stderr}`);
    const sharedEnvCid = shareOut.stdout.match(/newEnvelopeCid=([^ ]+)/)?.[1];
    assert.ok(sharedEnvCid && sharedEnvCid !== v3EnvCid, shareOut.stdout);
    pinnedTestCids.add(sharedEnvCid);

    // BAD CASE 3: Even after Bob's HPKE envelope exists in revision=2, Bob MUST STILL be denied
    // until 2-of-3 organizationSafe grants Bob on-chain Read ACL!
    const bobDeniedAfterEnvelopeBeforeAcl = await runCli(
      ["download", fileId, "3", path.join(tmpDir, "bob-still-no-acl.bin")],
      bobEnv
    );
    assert.equal(
      bobDeniedAfterEnvelopeBeforeAcl.ok,
      false,
      "Relayed envelope-set update alone must NOT grant Read ACL"
    );

    // GOOD CASE: 2-of-3 organizationSafe grants Bob file-level Read ACL.
    await execSafeTransaction({
      publicClient,
      walletClient,
      chainId: CHAIN_ID,
      safeAddress: bootState.organizationSafeAddress,
      ownerPrivateKeys: devAccounts.safeOwners.organization.map((o) => o.privateKey),
      to: govAddr,
      data: encodeFunctionData({
        abi: govArt.abi,
        functionName: "setFilePermission",
        args: [fileId, bobId, 0, true, keccak256(stringToBytes(`grant-bob-${runId}`))],
      }),
    });

    // Bob now downloads and decrypts shared V3 byte-for-byte.
    const bobOutV3 = path.join(tmpDir, "bob-v3.bin");
    const bobDlV3 = await runCli(["download", fileId, "3", bobOutV3], bobEnv);
    assert.equal(bobDlV3.ok, true, `Bob download V3 failed: ${bobDlV3.stderr}`);
    assert.equal(sha256File(bobOutV3), v1Sha, "Bob decrypted V3 must match original 1.15 MiB V1");

    // BAD CASE 4: Bob (Read-only, no Write ACL!) cannot modify the file.
    const bobModifyDenied = await runCli(["modify", fileId, v2Path], bobEnv);
    assert.equal(bobModifyDenied.ok, false, "Read-only Bob must be rejected on modify");
    console.log("  PASS: Unauthorized share & pre-ACL downloads denied (even after envelope update); Safe grant unlocked Bob V3 decrypt; Bob write rejected.");

    console.log("=== [9/10] Safe Revocation & Forward Key Isolation (V4) ===");
    const revokeReceipt = await execSafeTransaction({
      publicClient,
      walletClient,
      chainId: CHAIN_ID,
      safeAddress: bootState.organizationSafeAddress,
      ownerPrivateKeys: devAccounts.safeOwners.organization.map((o) => o.privateKey),
      to: govAddr,
      data: encodeFunctionData({
        abi: govArt.abi,
        functionName: "setFilePermission",
        args: [fileId, bobId, 0, false, keccak256(stringToBytes(`revoke-bob-${runId}`))],
      }),
    });

    const bobDeniedAfterRevoke = await runCli(["download", fileId, "3", path.join(tmpDir, "bob-revoked.bin")], bobEnv);
    assert.equal(bobDeniedAfterRevoke.ok, false, "revoked Bob must immediately be denied V3");

    const v4Path = path.join(tmpDir, "post-revoke-v4.bin");
    fs.writeFileSync(v4Path, "POST_REVOCATION_V4_BOB_EXCLUDED\n");
    const modV4 = await runCli(["modify", fileId, v4Path], aliceEnv);
    assert.equal(modV4.ok, true, modV4.stderr);
    const v4Block = Number(modV4.stdout.match(/block=(\d+)/)[1]);
    pinnedTestCids.add(modV4.stdout.match(/contentCid=([^ ]+)/)[1]);
    pinnedTestCids.add(modV4.stdout.match(/envelopeSetCid=([^ ]+)/)[1]);

    const bobDeniedV4 = await runCli(["download", fileId, "4", path.join(tmpDir, "bob-v4.bin")], bobEnv);
    assert.equal(bobDeniedV4.ok, false, "revoked Bob must be denied V4");
    console.log(`  PASS: Bob revoked via 2-of-3 Safe (block ${revokeReceipt.blockNumber}), immediately denied V3 & V4.`);

    console.log("=== [10/10] Contract Event Audit, Hash-Chained Off-Chain Audit, Rebuild, & Logout ===");
    await waitFor(async () => {
      const cp = psqlQuery(
        dotEnv,
        TEST_DB_NAME,
        `SELECT COALESCE(block_number, 0) FROM indexer_checkpoints WHERE chain_id = ${CHAIN_ID};`
      );
      return Number(cp || "0") >= v4Block;
    }, 15_000, "indexer catch-up to V4 block");

    // Verify off-chain restore audit via CLI.
    const auditRestore = await runCli(["audit", "--action", "file.version_restore", "--limit", "5"], aliceEnv);
    assert.equal(auditRestore.ok, true, auditRestore.stderr);
    assert.ok(auditRestore.stdout.includes('"restored_from_version":1'), auditRestore.stdout);

    // Verify contiguous Keccak-256 hash chain in PostgreSQL gateway_audit_events (broken links == 0).
    const brokenAuditLinks = psqlQuery(
      dotEnv,
      TEST_DB_NAME,
      `WITH ordered AS (
         SELECT sequence, previous_hash, record_hash,
                LAG(record_hash) OVER (ORDER BY sequence) AS expected_prev
         FROM gateway_audit_events
       )
       SELECT count(*) FROM ordered WHERE expected_prev IS NOT NULL AND previous_hash <> expected_prev;`
    );
    assert.equal(Number(brokenAuditLinks), 0, "gateway_audit_events hash chain must have 0 broken links");

    // Verify real finalized Besu contract events indexed across the entire lifecycle.
    const indexedNamesRaw = psqlQuery(
      dotEnv,
      TEST_DB_NAME,
      `SELECT DISTINCT event_name FROM indexed_contract_events WHERE chain_id = ${CHAIN_ID} ORDER BY event_name;`
    );
    const indexedNames = new Set(indexedNamesRaw.split(/\r?\n/).filter(Boolean));
    for (const expectedEvent of [
      "FolderCreated",
      "MemberRegistered",
      "FileCreated",
      "VersionAppended",
      "CurrentHeadAdvanced",
      "EnvelopeSetInitialized",
      "HistoricalReadAccessGranted",
      "ReadAccessGranted",
      "EnvelopeSetUpdated",
      "ReadAccessRevoked",
    ]) {
      assert.ok(
        indexedNames.has(expectedEvent),
        `expected indexed Besu event ${expectedEvent}; found: ${[...indexedNames].join(", ")}`
      );
    }

    // Verify explicit session revocation (cli logout -> immediate 401 on whoami).
    assert.equal((await runCli(["logout", "--session-file", aliceSession], aliceEnv)).ok, true);
    assert.equal((await runCli(["whoami"], aliceEnv)).ok, false, "whoami must fail immediately after logout");

    // Verify deterministic projection rebuild (`indexer --rebuild-projections`).
    indexerProc.kill("SIGINT");
    await new Promise((r) => setTimeout(r, 800));
    indexerProc = null;
    const rebuildProc = spawn(
      path.join(repoRoot, "target/debug/indexer"),
      ["--rebuild-projections"],
      { cwd: repoRoot, env: indexerEnv, stdio: ["ignore", "pipe", "pipe"] }
    );
    let rebuildStderr = "";
    rebuildProc.stderr.on("data", (d) => (rebuildStderr += d.toString()));
    await waitFor(() => rebuildStderr.includes("rebuilt indexer projections"), 15_000, "indexer --rebuild-projections");
    rebuildProc.kill("SIGINT");
    console.log("  PASS: Off-chain Keccak-256 audit chain unbroken, all 10 lifecycle Besu events indexed, logout revoked, projections rebuilt cleanly.");

    console.log("\nALL 10 FULL-STACK LIVE E2E VERIFICATION STAGES PASSED (0 MOCKS, GOOD + BAD CASES VERIFIED).");
  } catch (err) {
    failed = true;
    throw err;
  } finally {
    if (gatewayProc) {
      gatewayProc.kill("SIGTERM");
    }
    if (indexerProc) {
      indexerProc.kill("SIGTERM");
    }
    for (const cid of pinnedTestCids) {
      try {
        await fetch(`http://127.0.0.1:9094/pins/${cid}`, {
          method: "DELETE",
          headers: { Authorization: clusterAuthHeader },
        });
      } catch {
        // best-effort teardown
      }
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
    if (failed) {
      if (gatewayLogs.length) console.error("Gateway logs tail:\n", gatewayLogs.slice(-15).join(""));
      if (indexerLogs.length) console.error("Indexer logs tail:\n", indexerLogs.slice(-15).join(""));
    }
    if (gatewayProc && gatewayProc.exitCode === null) gatewayProc.kill("SIGKILL");
    if (indexerProc && indexerProc.exitCode === null) indexerProc.kill("SIGKILL");
  }
}

main()
  .then(() => process.exit(0))
  .catch((err) => {
    console.error("FULL-STACK E2E FAILED:", err);
    process.exit(1);
  });
