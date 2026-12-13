from __future__ import annotations

import json
import sys

import click
import frappe
from frappe.commands import get_site, pass_context


@click.command("verify-backups")
@click.option("--json-output", "as_json", is_flag=True, help="Output raw JSON report.")
@click.option("--fail-under", type=int, default=0, help="Exit non-zero if score is below threshold.")
@pass_context
def verify_backups(context, as_json: bool = False, fail_under: int = 0):
    """Run MaxFuzion's read-only Backup Integrity & RPO Verifier."""
    site = get_site(context)
    frappe.init(site=site)
    frappe.connect()
    try:
        from frappe_backup_verifier.engine.verifier import run_backup_verification

        report = run_backup_verification()
    finally:
        frappe.destroy()

    if as_json:
        click.echo(json.dumps(report, indent=2))
    else:
        s = report["summary"]
        click.echo(f"\nFrappe Backup Verifier v{report['app_version']} | Site: {report['site_name']}")
        click.echo(f"Score: {s['score']}/100 (Grade {s['grade']}) | {report['environment_mode']}\n")
        for c in report["checks"]:
            click.echo(f"[{c['status'].ljust(9)}] {c['id']} {c['title']} -> {c['observed']}")
        click.echo("")

    if fail_under and report["summary"]["score"] < fail_under:
        sys.exit(1)


commands = [verify_backups]
