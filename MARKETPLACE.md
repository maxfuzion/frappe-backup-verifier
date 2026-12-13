# Frappe Cloud Marketplace Submission Kit — `frappe_backup_verifier`

- **Title**: Frappe Backup Verifier
- **Documentation**: `https://github.com/maxfuzion/frappe-backup-verifier#readme`
- **Website**: `https://maxfuzion.com/tools/backup-verifier`
- **Support**: `https://github.com/maxfuzion/frappe-backup-verifier/issues`
- **Terms of Service**: `https://maxfuzion.com/terms`
- **Privacy Policy**: `https://maxfuzion.com/privacy`
- **Icon**: `frappe_backup_verifier/public/images/app-icon.png` (512×512 PNG, circular-safe)

## Short Summary (75 chars)
Read-only backup integrity, gzip health, off-site sync & RPO Desk scorecard.

## Long Description (Compliant: Zero CLI Commands)

Verify that your Frappe or ERPNext v15/v16 backups are actually recoverable before an outage hits. Open **Backup Verifier Scorecard** inside Frappe Desk as a System Manager to audit backup recency, archive integrity, encryption key readiness, and 3-2-1 off-site replication in seconds.

### Key Capabilities
- **Recency & RPO Monitoring:** Flags stale database dumps (>24h) and shallow rolling retention.
- **Archive Integrity & Size Anomaly Detection:** Inspects gzip headers to catch empty or corrupted dumps and alerts on unexpected >30% dump shrinkage.
- **Encryption Key & Attachments Verification:** Confirms your encryption key and public/private file archives are ready for clean disaster recovery.
- **3-2-1 Off-Site Replication Audit:** Checks S3, Google Drive, and Dropbox off-site backup posture and scheduler status, while automatically recognizing Frappe Cloud managed snapshots as *Delegated*.
- **Printable ISO-27001 Audit PDF:** Export a board-ready backup resilience report directly from Desk.
