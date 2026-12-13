from __future__ import annotations

import frappe
from frappe_backup_verifier.engine.verifier import run_backup_verification


@frappe.whitelist()
def run_verification() -> dict:
    """Run read-only Backup Integrity & RPO Verification. Restricted to System Managers."""
    frappe.only_for("System Manager")
    return run_backup_verification()
