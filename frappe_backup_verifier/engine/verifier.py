from __future__ import annotations

import datetime
import os
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from frappe_backup_verifier import __version__


@dataclass
class BackupCheck:
    id: str
    domain: str
    title: str
    severity: str
    status: str  # PASS | WARNING | CRITICAL | DELEGATED
    observed: str
    threshold: str
    impact: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def is_valid_gzip_header(path: Path) -> bool:
    """Inspect magic bytes without decompressing large SQL dumps."""
    try:
        with path.open("rb") as fh:
            return fh.read(2) == b"\x1f\x8b"
    except OSError:
        return False


def detect_managed_cloud(conf: dict[str, Any] | None = None) -> bool:
    if any(os.environ.get(k) for k in ("FRAPPE_CLOUD", "PRESS_SITE", "FC_BENCH")):
        return True
    if conf:
        host = str(conf.get("host_name") or "").lower()
        if host.endswith(".frappe.cloud") or host.endswith(".erpnext.com"):
            return True
    return False


def inspect_backup_directory(backups_dir: Path, now_ts: float | None = None) -> dict[str, Any]:
    """Read-only scan of sites/<site>/private/backups for SQL & file archives."""
    now = now_ts if now_ts is not None else time.time()
    sql_files: list[dict[str, Any]] = []
    files_archives = 0

    if backups_dir.exists() and backups_dir.is_dir():
        for entry in sorted(backups_dir.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
            if not entry.is_file():
                continue
            name = entry.name.lower()
            st = entry.stat()
            if name.endswith("-database.sql.gz") or name.endswith(".sql.gz"):
                sql_files.append(
                    {
                        "name": entry.name,
                        "size_bytes": st.st_size,
                        "age_hours": max(0.0, (now - st.st_mtime) / 3600.0),
                        "gzip_ok": is_valid_gzip_header(entry) if st.st_size >= 20 else False,
                    }
                )
            elif name.endswith("-files.tar") or name.endswith("-files.tar.gz"):
                files_archives += 1

    return {"sql_files": sql_files, "files_archives": files_archives}


def verify_from_snapshots(
    *,
    site_name: str,
    frappe_version: str,
    conf: dict[str, Any],
    backup_scan: dict[str, Any],
    offsite_providers: list[str],
    backup_limit: int,
    scheduler_enabled: bool,
    managed_cloud: bool | None = None,
) -> dict[str, Any]:
    """Pure deterministic verifier usable both inside Frappe and in offline unit tests."""
    is_cloud = detect_managed_cloud(conf) if managed_cloud is None else bool(managed_cloud)
    sql_files: list[dict[str, Any]] = backup_scan.get("sql_files") or []
    files_archives = int(backup_scan.get("files_archives") or 0)
    checks: list[BackupCheck] = []

    # BKP-01: Latest DB backup recency (RPO <= 24h)
    if is_cloud:
        status, observed = "DELEGATED", "Managed Cloud — Automated 6-hour snapshots by Frappe Cloud"
    elif not sql_files:
        status, observed = "CRITICAL", "0 database backup (.sql.gz) files found in private/backups"
    else:
        age_h = float(sql_files[0]["age_hours"])
        if age_h <= 24.0:
            status = "PASS"
        elif age_h <= 48.0:
            status = "WARNING"
        else:
            status = "CRITICAL"
        observed = f"Latest DB dump is {age_h:.1f}h old ({sql_files[0]['name']})"

    checks.append(
        BackupCheck(
            id="BKP-01",
            domain="Recency & RPO",
            title="Database Backup Recency (<= 24h RPO)",
            severity="CRITICAL",
            status=status,
            observed=observed,
            threshold="Latest .sql.gz dump <= 24 hours old",
            impact="Stale backups increase potential data loss window during ransomware, disk failure, or accidental deletion.",
            remediation="Verify bench scheduler is active and run: bench --site <your-site> backup --with-files",
        )
    )

    # BKP-02: Rolling backup count (>= 3)
    if is_cloud:
        status, observed = "DELEGATED", "Managed Cloud — Rolling retention managed by Frappe Cloud"
    elif len(sql_files) >= 3:
        status, observed = "PASS", f"{len(sql_files)} rolling database backups retained"
    elif len(sql_files) >= 1:
        status, observed = "WARNING", f"Only {len(sql_files)} database backup(s) found (target >= 3)"
    else:
        status, observed = "CRITICAL", "0 rolling backups available"

    checks.append(
        BackupCheck(
            id="BKP-02",
            domain="Recency & RPO",
            title="Rolling Backup Retention Depth",
            severity="WARNING",
            status=status,
            observed=observed,
            threshold=">= 3 rolling backups retained",
            impact="Keeping only 1 backup means a silent corruption overwrites your sole recovery point.",
            remediation="Desk -> System Settings -> Backup -> Set Number of Backups to at least 5.",
        )
    )

    # BKP-03: Latest archive gzip integrity & non-empty size
    if is_cloud:
        status, observed = "DELEGATED", "Managed Cloud — Snapshot checksums managed by Frappe Cloud"
    elif not sql_files:
        status, observed = "CRITICAL", "No .sql.gz archive available to verify"
    else:
        latest = sql_files[0]
        size_kb = latest["size_bytes"] / 1024.0
        if latest["size_bytes"] < 1024 or not latest["gzip_ok"]:
            status = "CRITICAL"
            observed = f"Corrupt or empty dump ({size_kb:.1f} KB, gzip_header={latest['gzip_ok']})"
        else:
            status = "PASS"
            observed = f"Valid gzip header · {size_kb / 1024.0:.2f} MB ({latest['name']})"

    checks.append(
        BackupCheck(
            id="BKP-03",
            domain="Archive Integrity",
            title="Database Archive Gzip Header & Non-Empty Check",
            severity="CRITICAL",
            status=status,
            observed=observed,
            threshold="Valid gzip magic bytes (1f 8b) and size >= 1 KB",
            impact="Truncated or 0-byte SQL dumps look present in directory listings yet fail completely during disaster recovery.",
            remediation="Check mysqldump permissions, disk free space (`df -h`), and run a fresh manual backup.",
        )
    )

    # BKP-04: Sudden dump size drop anomaly (>30% shrinkage)
    if is_cloud:
        status, observed = "DELEGATED", "Managed Cloud — Delegated to Frappe Cloud"
    elif len(sql_files) < 2:
        status, observed = "PASS" if sql_files else "WARNING", "Need >= 2 backups to compare dump size trend"
    else:
        cur_sz = max(1, int(sql_files[0]["size_bytes"]))
        prev_sz = max(1, int(sql_files[1]["size_bytes"]))
        drop_pct = ((prev_sz - cur_sz) / prev_sz) * 100.0
        if drop_pct > 30.0:
            status = "CRITICAL"
            observed = f"Latest dump shrank by {drop_pct:.1f}% vs previous backup"
        else:
            status = "PASS"
            observed = f"Size delta within normal range ({-drop_pct:+.1f}% vs previous dump)"

    checks.append(
        BackupCheck(
            id="BKP-04",
            domain="Archive Integrity",
            title="Backup Size Drop Anomaly Detection",
            severity="CRITICAL",
            status=status,
            observed=observed,
            threshold="No unexpected >30% dump size shrinkage",
            impact="A sudden >30% drop often signals a crashed mysqldump mid-stream or accidental table truncation.",
            remediation="Inspect backup cron logs and test-restore the latest dump onto a staging database immediately.",
        )
    )

    # BKP-05: Files archive coverage
    if is_cloud:
        status, observed = "DELEGATED", "Managed Cloud — Managed by Frappe Cloud"
    elif files_archives > 0:
        status, observed = "PASS", f"{files_archives} attachment/file tar archive(s) present"
    else:
        status, observed = "WARNING", "0 file tar archives found (only database dumps present)"

    checks.append(
        BackupCheck(
            id="BKP-05",
            domain="Archive Integrity",
            title="Public & Private Attachments Backup Coverage",
            severity="WARNING",
            status=status,
            observed=observed,
            threshold="At least 1 files tar archive present",
            impact="Database-only backups lose scanned invoices, employee documents, and PDFs stored in public/private files.",
            remediation="Include `--with-files` in your scheduled backup script or enable S3/Off-site file sync.",
        )
    )

    # BKP-06: Encryption key presence
    has_key = bool(conf.get("encryption_key"))
    checks.append(
        BackupCheck(
            id="BKP-06",
            domain="Encryption & Key Safety",
            title="Site Encryption Key Ready for Restore",
            severity="CRITICAL",
            status="PASS" if has_key else "CRITICAL",
            observed="Present in site_config.json (redacted)" if has_key else "Missing encryption_key",
            threshold="Non-empty encryption_key stored securely outside DB",
            impact="Restoring a database backup without matching site_config.json encryption_key breaks SMTP, API secrets, and integrations.",
            remediation="Back up site_config.json separately in an encrypted enterprise vault (never inside the database).",
        )
    )

    # BKP-07: Off-site replication configured (3-2-1 Rule)
    if is_cloud:
        status, observed = "DELEGATED", "Managed Cloud — Off-site S3 replication handled by Frappe Cloud"
    elif offsite_providers:
        status, observed = "PASS", f"Off-site provider(s) active: {', '.join(offsite_providers)}"
    else:
        status, observed = "CRITICAL", "0 native off-site backup providers enabled (local VM only)"

    checks.append(
        BackupCheck(
            id="BKP-07",
            domain="Off-Site Resilience",
            title="Off-Site Backup Replication (3-2-1 Rule)",
            severity="CRITICAL",
            status=status,
            observed=observed,
            threshold="At least 1 off-site destination (S3 / OCI Object Storage / R2 / Google Drive)",
            impact="If backups stay only on the ERP VM disk, a single host failure or ransomware event destroys both live ERP and backups.",
            remediation="Configure Desk -> S3 Backup Settings (or OCI Object Storage / rclone off-VM sync) with versioning enabled.",
        )
    )

    # BKP-08: Backup retention limit & scheduler health
    sched_ok = bool(scheduler_enabled) and backup_limit >= 3
    checks.append(
        BackupCheck(
            id="BKP-08",
            domain="Off-Site Resilience",
            title="Scheduler Active & Retention Limit Configured",
            severity="WARNING",
            status="PASS" if sched_ok else "WARNING",
            observed=f"scheduler_enabled = {int(scheduler_enabled)}, backup_limit = {backup_limit}",
            threshold="scheduler_enabled = 1 and backup_limit >= 3",
            impact="Paused schedulers silently halt automated backups until someone discovers the gap during an outage.",
            remediation="Run `bench --site <your-site> enable-scheduler` and set System Settings -> Backup Limit >= 5.",
        )
    )

    serialized = [c.to_dict() for c in checks]
    score = 100
    counts = {"PASS": 0, "WARNING": 0, "CRITICAL": 0, "DELEGATED": 0}
    for c in serialized:
        st = c["status"]
        counts[st] = counts.get(st, 0) + 1
        if st == "CRITICAL":
            score -= 20
        elif st == "WARNING":
            score -= 8
    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"

    return {
        "app_version": __version__,
        "site_name": site_name,
        "frappe_version": frappe_version,
        "environment_mode": "Frappe Cloud Managed" if is_cloud else "Self-Hosted / On-Premise",
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "summary": {"score": score, "grade": grade, "counts": counts, "total_checks": len(serialized)},
        "checks": serialized,
    }


def run_backup_verification() -> dict[str, Any]:
    """Live read-only collector executed inside Frappe."""
    import frappe

    conf = dict(frappe.conf or {})
    site_path = Path(frappe.get_site_path())
    backup_scan = inspect_backup_directory(site_path / "private" / "backups")

    offsite: list[str] = []
    for dt, label in (
        ("S3 Backup Settings", "S3 / Compatible Object Storage"),
        ("Google Drive", "Google Drive"),
        ("Dropbox Settings", "Dropbox"),
    ):
        if frappe.db.exists("DocType", dt):
            try:
                if int(frappe.db.get_single_value(dt, "enabled") or 0):
                    offsite.append(label)
            except Exception:
                pass

    sys_settings = frappe.get_single("System Settings")
    backup_limit = int(getattr(sys_settings, "backup_limit", 3) or 3)
    scheduler_enabled = not bool(conf.get("pause_scheduler"))

    return verify_from_snapshots(
        site_name=getattr(frappe.local, "site", "unknown"),
        frappe_version=getattr(frappe, "__version__", "unknown"),
        conf=conf,
        backup_scan=backup_scan,
        offsite_providers=offsite,
        backup_limit=backup_limit,
        scheduler_enabled=scheduler_enabled,
    )
