import gzip
import tempfile
import unittest
from pathlib import Path

from frappe_backup_verifier.engine.verifier import inspect_backup_directory, verify_from_snapshots


class TestFrappeBackupVerifier(unittest.TestCase):
    def test_healthy_backups_score_grade_a(self):
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp)
            for idx in range(3):
                payload = "".join(
                    f"INSERT INTO `tabGL Entry` VALUES ('GLE-{idx}-{i:05d}', 'Company', {i * 13.75:.2f});\n"
                    for i in range(250)
                ).encode("utf-8")
                with gzip.open(bdir / f"2026121{idx}_010000-site-database.sql.gz", "wb") as gz:
                    gz.write(payload)
            (bdir / "20261212_010000-site-files.tar").write_bytes(b"tar-content")

            scan = inspect_backup_directory(bdir)
            report = verify_from_snapshots(
                site_name="erp.maxfuzion.com",
                frappe_version="16.2.0",
                conf={"encryption_key": "present"},
                backup_scan=scan,
                offsite_providers=["S3 / Compatible Object Storage"],
                backup_limit=5,
                scheduler_enabled=True,
                managed_cloud=False,
            )
            self.assertEqual(report["summary"]["score"], 100)
            self.assertEqual(report["summary"]["grade"], "A")

    def test_corrupt_zero_byte_dump_and_no_offsite_flags_critical(self):
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp)
            (bdir / "20261212_010000-site-database.sql.gz").write_bytes(b"not-a-gzip")

            scan = inspect_backup_directory(bdir)
            report = verify_from_snapshots(
                site_name="broken.local",
                frappe_version="15.40.0",
                conf={},
                backup_scan=scan,
                offsite_providers=[],
                backup_limit=1,
                scheduler_enabled=False,
                managed_cloud=False,
            )
            self.assertLess(report["summary"]["score"], 40)
            self.assertGreaterEqual(report["summary"]["counts"]["CRITICAL"], 3)

    def test_frappe_cloud_delegates_host_checks(self):
        report = verify_from_snapshots(
            site_name="acme.frappe.cloud",
            frappe_version="16.2.0",
            conf={"host_name": "https://acme.frappe.cloud", "encryption_key": "present"},
            backup_scan={"sql_files": [], "files_archives": 0},
            offsite_providers=[],
            backup_limit=5,
            scheduler_enabled=True,
            managed_cloud=True,
        )
        self.assertEqual(report["summary"]["score"], 100)
        self.assertGreaterEqual(report["summary"]["counts"]["DELEGATED"], 5)


if __name__ == "__main__":
    unittest.main()
