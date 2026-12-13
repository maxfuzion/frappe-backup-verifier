frappe.pages["backup-verifier-scorecard"].on_page_load = function (wrapper) {
  const page = frappe.ui.make_app_page({
    parent: wrapper,
    title: __("Backup Verifier Scorecard"),
    single_column: true,
  });

  const $body = $('<div class="mf-bkp-wrap"></div>').appendTo(page.body);
  const esc = (v) => frappe.utils.escape_html(String(v == null ? "" : v));

  function render(r) {
    const s = r.summary;
    $body.html(`
      <div class="mf-bkp-card" style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;">
        <div>
          <h2 style="margin:0 0 4px;font-size:20px;font-weight:800;">Backup Integrity &amp; ISO-27001 RPO Scorecard</h2>
          <div class="mf-bkp-mono" style="font-size:12px;color:#475569;">Site: ${esc(r.site_name)} · Frappe ${esc(r.frappe_version)} · ${esc(r.environment_mode)} · ${esc(r.generated_at)}</div>
        </div>
        <div class="mf-bkp-actions" style="display:flex;gap:8px;">
          <button type="button" class="btn btn-primary btn-sm" data-act="rescan">Re-Verify Backups</button>
          <button type="button" class="btn btn-default btn-sm" data-act="print">Export Audit PDF</button>
        </div>
      </div>

      <div class="mf-bkp-kpis">
        <div class="mf-bkp-card" style="margin:0;"><div style="font-size:11px;font-weight:700;color:#475569;text-transform:uppercase;">Resilience Score</div><div class="mf-bkp-mono" style="font-size:26px;font-weight:800;margin-top:6px;">${esc(s.score)}/100 · ${esc(s.grade)}</div></div>
        <div class="mf-bkp-card" style="margin:0;"><div style="font-size:11px;font-weight:700;color:#475569;text-transform:uppercase;">Critical</div><div class="mf-bkp-mono" style="font-size:26px;font-weight:800;color:#dc2626;margin-top:6px;">${esc(s.counts.CRITICAL)}</div></div>
        <div class="mf-bkp-card" style="margin:0;"><div style="font-size:11px;font-weight:700;color:#475569;text-transform:uppercase;">Warnings</div><div class="mf-bkp-mono" style="font-size:26px;font-weight:800;color:#d97706;margin-top:6px;">${esc(s.counts.WARNING)}</div></div>
        <div class="mf-bkp-card" style="margin:0;"><div style="font-size:11px;font-weight:700;color:#475569;text-transform:uppercase;">Passed</div><div class="mf-bkp-mono" style="font-size:26px;font-weight:800;color:#16a34a;margin-top:6px;">${esc(s.counts.PASS)}</div></div>
        <div class="mf-bkp-card" style="margin:0;"><div style="font-size:11px;font-weight:700;color:#475569;text-transform:uppercase;">Cloud Delegated</div><div class="mf-bkp-mono" style="font-size:26px;font-weight:800;color:#0284c7;margin-top:6px;">${esc(s.counts.DELEGATED)}</div></div>
      </div>

      <div class="mf-bkp-card" style="padding:0;overflow:hidden;">
        <table class="mf-bkp-table">
          <thead><tr><th style="width:85px;">ID</th><th>Control &amp; Remediation</th><th style="width:120px;">Status</th><th style="width:270px;">Observed State</th></tr></thead>
          <tbody>
            ${r.checks.map((c) => `
              <tr>
                <td class="mf-bkp-mono" style="font-weight:700;">${esc(c.id)}</td>
                <td>
                  <div style="font-weight:700;">${esc(c.title)}</div>
                  <div style="font-size:12px;color:#475569;">${esc(c.domain)} · Target: ${esc(c.threshold)}</div>
                  ${(c.status === "CRITICAL" || c.status === "WARNING") ? `<div style="margin-top:6px;padding:8px 10px;background:#f7fafd;border:1px solid #d5e1ec;border-radius:6px;font-size:12px;"><strong>Action:</strong> ${esc(c.remediation)}</div>` : ""}
                </td>
                <td class="mf-st-${esc(c.status)}">${esc(c.status)}</td>
                <td class="mf-bkp-mono" style="font-size:12px;">${esc(c.observed)}</td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      </div>

      <div class="mf-bkp-card" style="background:#f7fafd;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;font-size:13px;color:#475569;">
        <div><strong>frappe-backup-verifier</strong> (MIT) by <strong>MaxFuzion Custom Solutions</strong> · Read-only verification.</div>
        <a href="https://maxfuzion.com/#contact" target="_blank" rel="noopener noreferrer" style="color:#005f9e;font-weight:700;text-decoration:none;">Need automated off-VM encrypted backups &amp; DR drills? Contact MaxFuzion →</a>
      </div>
    `);

    $body.find('[data-act="rescan"]').on("click", load);
    $body.find('[data-act="print"]').on("click", () => window.print());
  }

  function load() {
    $body.html('<div class="mf-bkp-card">Verifying database backups, gzip headers, encryption key, and off-site sync...</div>');
    frappe.call({
      method: "frappe_backup_verifier.api.run_verification",
      callback: (r) => r && r.message && render(r.message),
    });
  }

  load();
};
