# Scanner (`crates/scanner`)

Client-side pre-upload and post-decryption scanning adapters implementing
`ports::PreUploadScanner` and `ports::PostDecryptionScanner`
(`TECHNICAL_SPECIFICATION.md` §§12.1, 14).

## Contents

- **Pre-Upload (`PreUploadScanner`):**
  - `DisabledScanner` — default MVP adapter (`ScannerMode::Disabled`), which
    performs no inspection and returns `ScanOutcome::Skipped` /
    `ScanVerdict::Allow`.
  - Re-exports `PreUploadScanner`, `ScannerMode` (`Disabled` default, `Warn`,
    `Enforce`), `ScanOutcome`, `ScanVerdict`, and `evaluate_scan_outcome`.
- **Advisory Post-Decryption (`PostDecryptionScanner`):**
  - `HeuristicPostDecryptionScanner` — enabled by default on download
    (`RRDS_POST_DECRYPT_SCANNER=heuristic`), inspecting verified decrypted bytes
    and output filenames for suspicious code/indicators (EICAR test vector,
    ELF/PE/Mach-O headers, double-extension masquerading, encoded PowerShell /
    pipe-to-shell downloaders, Office VBA auto-exec macros, embedded active
    script code). Always advisory: flags risks so the user is notified before
    opening without disabling file access.
  - `DisabledPostDecryptionScanner` — explicit opt-out adapter (`Skipped`).
  - Re-exports `PostDecryptionScanner`, `PostDecryptionScanOutcome`, and
    `EICAR_TEST_SIGNATURE`.

## Design Boundary

- Depends strictly on `domain` and `ports` (zero network, storage, database, or
  blockchain dependencies).
- All scanning runs strictly on the user endpoint (before encryption on upload;
  after CARv1 + AES-256-GCM verification on download). The gateway, indexer,
  and storage nodes never inspect or receive plaintext. No `trustedVersion`
  flag exists on-chain.

## Verification

```shell
cargo test -p scanner --locked --offline
```
