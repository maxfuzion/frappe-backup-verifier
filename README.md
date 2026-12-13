# frappe-backup-verifier

**Read-only Backup Integrity, Encryption Key, Off-Site Replication & ISO-27001 RPO Scorecard for Frappe & ERPNext v15/v16.**

Built and maintained under the **MIT License** by [MaxFuzion Custom Solutions](https://maxfuzion.com).

- **Live Browser Sandbox (EN / RU, no login):** https://maxfuzion.com/tools/backup-verifier

## Controls Verified (8 Strictly Read-Only Checks)
- **Recency & RPO (`BKP-01` – `BKP-02`)**: Verifies latest `.sql.gz` dump age (`<= 24h`) and rolling retention depth (`>= 3`).
- **Archive Integrity (`BKP-03` – `BKP-05`)**: Validates gzip magic bytes (`1f 8b`), catches empty/0-byte dumps, detects sudden `>30%` dump shrinkage anomalies, and checks file attachment archive coverage.
- **Encryption & Key Safety (`BKP-06`)**: Confirms `encryption_key` readiness for clean disaster recovery without printing secrets.
- **Off-Site Resilience (`BKP-07` – `BKP-08`)**: Verifies 3-2-1 off-site replication (S3 / OCI / Google Drive / Dropbox), scheduler health, and retention limits. Automatically marks managed Frappe Cloud infrastructure checks `DELEGATED`.

## Installation

### Option 1: Frappe Cloud Marketplace
Install **Frappe Backup Verifier** onto your Frappe v15 or v16 bench from the Frappe Cloud Marketplace, then open **Backup Verifier Scorecard** (`/app/backup-verifier-scorecard`) as a System Manager.

### Option 2: Self-Hosted Bench
```bash
bench get-app --branch main https://github.com/maxfuzion/frappe-backup-verifier.git
bench --site your-site.com install-app frappe_backup_verifier
bench --site your-site.com migrate
```

### CLI Verification
```bash
bench --site your-site.com verify-backups
bench --site your-site.com verify-backups --json-output
```

## MaxFuzion Open-Source Frappe Suite (MIT)
- [frappe-sec-audit](https://github.com/maxfuzion/frappe-sec-audit) — 24-check Security, RBAC & MariaDB Auditor ([Sandbox](https://maxfuzion.com/tools/sec-audit))
- [frappe-rtl-shield](https://github.com/maxfuzion/frappe-rtl-shield) — Scoped Urdu (`ur`) & Arabic (`ar`) RTL UI Hygiene ([Sandbox](https://maxfuzion.com/tools/rtl-shield))
- [frappe-backup-verifier](https://github.com/maxfuzion/frappe-backup-verifier) — Backup Integrity & ISO-27001 RPO Guard ([Sandbox](https://maxfuzion.com/tools/backup-verifier))
- [frappe-tax-diagnostics](https://github.com/maxfuzion/frappe-tax-diagnostics) — ZATCA TLV QR & FBR Pakistan E-Invoicing Validator ([Sandbox](https://maxfuzion.com/tools/tax-diagnostics))

## License
MIT © MaxFuzion Custom Solutions
