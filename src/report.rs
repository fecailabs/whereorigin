use crate::cli::ReportFormat;
use crate::model::{HostStatus, ScanReport};
use crate::risk::{self, Summary};

pub fn generate(report: &ScanReport, format: ReportFormat) -> String {
    let empty = crate::model::Origins::default();
    let origins = report.origins.as_ref().unwrap_or(&empty);
    let summary = risk::summarize(&report.results, origins);
    match format {
        ReportFormat::Txt => render_txt(report, &summary),
        ReportFormat::Md => render_md(report, &summary),
        ReportFormat::Html => render_html(report, &summary),
    }
}

fn real_count(report: &ScanReport) -> usize {
    report
        .results
        .iter()
        .filter(|h| h.status == HostStatus::Found && !h.ips.is_empty())
        .count()
}

fn render_txt(report: &ScanReport, summary: &Summary) -> String {
    let mut out = String::new();
    out.push_str("whereorigin report\n==================\n\n");
    out.push_str(&format!("Overall severity: {}\n", summary.overall));
    out.push_str(&format!("Directly exposed hosts: {}\n", real_count(report)));
    out.push_str("\nSeverity counts:\n");
    for sev in risk::SEVERITIES.iter().rev() {
        out.push_str(&format!(
            "  {:<9} {}\n",
            sev,
            summary.counts.get(*sev).copied().unwrap_or(0)
        ));
    }
    out.push_str("\nFindings:\n");
    for risk in &summary.risks {
        let scope = if risk.subdomain.is_empty() {
            String::new()
        } else {
            format!(" <{}>", risk.subdomain)
        };
        out.push_str(&format!(
            "  [{}] {} {}{} ({})\n",
            risk.severity.to_uppercase(),
            risk.kind,
            risk.target,
            scope,
            risk.reasons.join(", ")
        ));
    }
    out
}

fn render_md(report: &ScanReport, summary: &Summary) -> String {
    let mut out = String::new();
    out.push_str("# whereorigin report\n\n");
    out.push_str(&format!("**Overall severity:** `{}`\n\n", summary.overall));
    out.push_str(&format!(
        "**Directly exposed hosts:** {}\n\n",
        real_count(report)
    ));
    out.push_str("## Severity summary\n\n| Severity | Count |\n|----------|-------|\n");
    for sev in risk::SEVERITIES.iter().rev() {
        out.push_str(&format!(
            "| {} | {} |\n",
            sev,
            summary.counts.get(*sev).copied().unwrap_or(0)
        ));
    }
    out.push_str("\n## Findings\n\n| Severity | Type | Target | Scope | Reasons |\n|----------|------|--------|-------|---------|\n");
    for risk in &summary.risks {
        out.push_str(&format!(
            "| {} | {} | `{}` | {} | {} |\n",
            risk.severity,
            risk.kind,
            risk.target,
            risk.subdomain,
            risk.reasons.join(", ")
        ));
    }
    out
}

fn render_html(report: &ScanReport, summary: &Summary) -> String {
    let mut rows = String::new();
    for risk in &summary.risks {
        rows.push_str(&format!(
            "<tr class=\"{}\"><td>{}</td><td>{}</td><td><code>{}</code></td><td>{}</td></tr>",
            risk.severity,
            risk.severity,
            risk.kind,
            html_escape(&risk.target),
            risk.reasons.join(", ")
        ));
    }
    let mut counts = String::new();
    for sev in risk::SEVERITIES.iter().rev() {
        counts.push_str(&format!(
            "<li><b>{}</b>: {}</li>",
            sev,
            summary.counts.get(*sev).copied().unwrap_or(0)
        ));
    }
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>whereorigin report</title>\
<style>body{{font-family:system-ui,sans-serif;margin:2rem;background:#0f1117;color:#e6e6e6}}\
table{{border-collapse:collapse;width:100%}}th,td{{padding:.5rem .75rem;border-bottom:1px solid #2a2f3a;text-align:left}}\
code{{color:#8be9fd}}tr.critical td:first-child{{color:#ff5555;font-weight:700}}tr.high td:first-child{{color:#ffb86c}}\
tr.medium td:first-child{{color:#f1fa8c}}tr.low td:first-child{{color:#8be9fd}}tr.info td:first-child{{color:#6272a4}}\
</style></head><body><h1>whereorigin report</h1><p>Overall severity: <b>{}</b></p>\
<p>Directly exposed hosts: {}</p><ul>{}</ul>\
<table><thead><tr><th>Severity</th><th>Type</th><th>Target</th><th>Reasons</th></tr></thead><tbody>{}</tbody></table>\
</body></html>",
        summary.overall,
        real_count(report),
        counts,
        rows
    )
}

fn html_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
