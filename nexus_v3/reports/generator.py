"""
reports/generator.py — ReportGenerator v2
Professional bug bounty reports: HTML (platform-ready) + Markdown + JSON.

Features:
  - Dark-mode HTML dashboard with severity charts
  - Intigriti/YesWeHack ready Markdown
  - Full JSON machine-readable output
  - Attack chain visualisation
  - Bounty estimation table
  - Executive summary section
"""
from __future__ import annotations

import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Any, Optional

log = logging.getLogger("nexus.reports")

# ── Severity palette ──────────────────────────────────────────────────────────

SEV_COLOR = {
    "critical": "#ef4444",
    "high":     "#f97316",
    "medium":   "#eab308",
    "low":      "#22c55e",
    "info":     "#3b82f6",
}
SEV_BADGE = {
    "critical": "🔴 CRITICAL",
    "high":     "🟠 HIGH",
    "medium":   "🟡 MEDIUM",
    "low":      "🟢 LOW",
    "info":     "🔵 INFO",
}
SEV_ORDER = ["critical", "high", "medium", "low", "info"]


class ReportGenerator:

    def __init__(self, output_dir: Path):
        self.out = Path(output_dir)
        self.out.mkdir(parents=True, exist_ok=True)

    # ── Public entry point ────────────────────────────────────────────────────

    async def generate_all(
        self,
        target:   str,
        session:  str,
        platform: str,
        plan:     dict,
        intel:    dict,
        scan,                   # ScanResult
        chains:   List[dict],
        analysis: dict,
        formats:  str = "all",
    ) -> Dict[str, str]:
        ts   = datetime.now().strftime("%Y%m%d_%H%M%S")
        slug = (target.replace("https://", "").replace("http://", "")
                      .replace("/", "_").replace(":", "_"))
        base = f"{slug}_{ts}"

        reports: Dict[str, str] = {}

        # JSON always generated
        jp = self.out / f"{base}.json"
        self._write_json(jp, target, session, platform, plan, intel, scan, chains, analysis)
        reports["json"] = str(jp)

        if formats in ("html", "all"):
            hp = self.out / f"{base}.html"
            self._write_html(hp, target, session, platform, intel, scan, chains, analysis)
            reports["html"] = str(hp)

        if formats in ("md", "all"):
            mp = self.out / f"{base}.md"
            self._write_markdown(mp, target, session, platform, scan, chains, analysis)
            reports["md"] = str(mp)

        return reports

    # ── JSON ──────────────────────────────────────────────────────────────────

    def _write_json(self, path, target, session, platform, plan, intel, scan, chains, analysis):
        data = {
            "nexus_version": "2.0",
            "session_id":    session,
            "target":        target,
            "platform":      platform,
            "generated_at":  datetime.now().isoformat(),
            "summary": {
                "total_findings":  analysis.get("total_findings", 0),
                "critical":        len(scan.findings.get("critical", [])),
                "high":            len(scan.findings.get("high", [])),
                "medium":          len(scan.findings.get("medium", [])),
                "low":             len(scan.findings.get("low", [])),
                "info":            len(scan.findings.get("info", [])),
                "chains":          len(chains),
                "bounty_est_eur":  analysis.get("total_bounty_eur", 0),
                "waf_type":        scan.waf_type,
                "scan_duration_s": scan.duration,
            },
            "intel": {
                k: v for k, v in intel.items()
                if k not in ("headers",)           # skip raw headers blob
            },
            "findings":   scan.findings,
            "chains":     chains,
            "bounty":     analysis.get("bounty_breakdown", [])[:30],
            "errors":     scan.errors,
            "plan":       plan,
        }
        path.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
        log.info("JSON report → %s", path)

    # ── HTML ──────────────────────────────────────────────────────────────────

    def _write_html(self, path, target, session, platform, intel, scan, chains, analysis):
        total  = analysis.get("total_findings", 0)
        crits  = len(scan.findings.get("critical", []))
        highs  = len(scan.findings.get("high",     []))
        meds   = len(scan.findings.get("medium",   []))
        lows   = len(scan.findings.get("low",      []))
        bounty = analysis.get("total_bounty_eur", 0)

        findings_html = self._html_findings(scan.findings)
        chains_html   = self._html_chains(chains)
        bounty_html   = self._html_bounty(analysis.get("bounty_breakdown", [])[:20])
        intel_html    = self._html_intel(intel)

        # Severity donut data
        chart_data = json.dumps([crits, highs, meds, lows])

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Nexus Hunter v2 — {target}</title>
<script src="https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.1/chart.umd.min.js"></script>
<style>
:root{{
  --bg:#0a0d14;--card:#111827;--border:#1f2937;--text:#f1f5f9;
  --muted:#94a3b8;--accent:#6366f1;--accent2:#8b5cf6;
}}
*{{box-sizing:border-box;margin:0;padding:0}}
body{{background:var(--bg);color:var(--text);font-family:'Segoe UI',system-ui,sans-serif;padding:20px;line-height:1.6}}
.header{{background:linear-gradient(135deg,#1e1b4b 0%,#312e81 50%,#1e1b4b 100%);border-radius:16px;padding:36px;margin-bottom:24px;position:relative;overflow:hidden}}
.header::before{{content:'';position:absolute;inset:0;background:url("data:image/svg+xml,%3Csvg width='60' height='60' viewBox='0 0 60 60' xmlns='http://www.w3.org/2000/svg'%3E%3Cg fill='none' fill-rule='evenodd'%3E%3Cg fill='%236366f1' fill-opacity='0.05'%3E%3Cpath d='M36 34v-4h-2v4h-4v2h4v4h2v-4h4v-2h-4zm0-30V0h-2v4h-4v2h4v4h2V6h4V4h-4zM6 34v-4H4v4H0v2h4v4h2v-4h4v-2H6zM6 4V0H4v4H0v2h4v4h2V6h4V4H6z'/%3E%3C/g%3E%3C/g%3E%3C/svg%3E")}}
.header h1{{font-size:2rem;color:#a5b4fc;position:relative;z-index:1}}
.header .meta{{color:var(--muted);margin-top:8px;position:relative;z-index:1;font-size:0.9rem}}
.header .meta strong{{color:#e2e8f0}}
.stats-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:14px;margin-bottom:24px}}
.stat{{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:20px;text-align:center}}
.stat-num{{font-size:2.2rem;font-weight:700;line-height:1}}
.stat-label{{color:var(--muted);font-size:0.8rem;margin-top:6px;text-transform:uppercase;letter-spacing:0.05em}}
.critical{{color:#f87171}}.high{{color:#fb923c}}.medium{{color:#fbbf24}}.low{{color:#4ade80}}.info{{color:#60a5fa}}.bounty{{color:#34d399}}.chains-c{{color:#a78bfa}}
.row{{display:grid;grid-template-columns:1fr 280px;gap:20px;margin-bottom:24px;align-items:start}}
section{{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:24px;margin-bottom:20px}}
section h2{{font-size:1.1rem;color:#a5b4fc;margin-bottom:16px;padding-bottom:10px;border-bottom:1px solid var(--border);display:flex;align-items:center;gap:8px}}
.finding{{background:#0a0d14;border-left:4px solid #374151;border-radius:8px;padding:14px;margin-bottom:10px;transition:border-color .2s}}
.finding.critical{{border-left-color:#ef4444}}.finding.high{{border-left-color:#f97316}}
.finding.medium{{border-left-color:#eab308}}.finding.low{{border-left-color:#22c55e}}.finding.info{{border-left-color:#3b82f6}}
.finding-title{{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px}}
.finding-name{{font-weight:600;font-size:0.95rem}}
.badge{{padding:3px 10px;border-radius:999px;font-size:0.72rem;font-weight:700;white-space:nowrap}}
.finding-url{{color:var(--muted);font-size:0.82rem;margin-top:5px;font-family:monospace;word-break:break-all}}
.finding-evidence{{color:#d1d5db;font-size:0.82rem;margin-top:5px;background:#1f2937;padding:8px;border-radius:6px;font-family:monospace;word-break:break-all}}
.finding-bounty{{color:#34d399;font-size:0.82rem;margin-top:5px;font-weight:500}}
.chain{{background:#0a0d14;border:1px solid #312e81;border-radius:10px;padding:18px;margin-bottom:14px}}
.chain-title{{font-weight:700;color:#a5b4fc;font-size:1rem;margin-bottom:8px;display:flex;align-items:center;gap:8px;flex-wrap:wrap}}
.chain-coverage{{font-size:0.78rem;padding:2px 8px;border-radius:4px;background:#1e1b4b}}
.chain-desc{{color:var(--muted);font-size:0.88rem;margin:8px 0;line-height:1.6}}
.chain-fix{{background:#0d2818;border-radius:8px;padding:12px;font-size:0.83rem;color:#4ade80;white-space:pre-line;margin-top:8px}}
.chain-tags{{display:flex;flex-wrap:wrap;gap:6px;margin:8px 0}}
.tag{{background:#1e1b4b;color:#a5b4fc;padding:2px 8px;border-radius:4px;font-size:0.78rem}}
table{{width:100%;border-collapse:collapse;font-size:0.88rem}}
th{{text-align:left;padding:10px 12px;background:#0a0d14;color:var(--muted);font-weight:600;font-size:0.8rem;text-transform:uppercase;letter-spacing:0.04em}}
td{{padding:10px 12px;border-top:1px solid var(--border)}}
tr:hover td{{background:#1f2937}}
.chart-wrap{{position:relative;height:220px}}
.intel-grid{{display:grid;grid-template-columns:1fr 1fr;gap:12px}}
.intel-item h4{{color:var(--muted);font-size:0.78rem;text-transform:uppercase;letter-spacing:0.05em;margin-bottom:6px}}
.tags{{display:flex;flex-wrap:wrap;gap:4px}}
.footer{{text-align:center;color:var(--muted);font-size:0.8rem;margin-top:32px;padding-top:20px;border-top:1px solid var(--border)}}
@media(max-width:768px){{.row{{grid-template-columns:1fr}}.stats-grid{{grid-template-columns:repeat(4,1fr)}}.intel-grid{{grid-template-columns:1fr}}}}
</style>
</head>
<body>

<div class="header">
  <h1>⚡ NEXUS HUNTER v2</h1>
  <div class="meta">
    <strong>Target:</strong> {target} &nbsp;|&nbsp;
    <strong>Platform:</strong> {platform.upper()} &nbsp;|&nbsp;
    <strong>WAF:</strong> {scan.waf_type} &nbsp;|&nbsp;
    <strong>Session:</strong> <code style="color:#94a3b8">{session}</code><br>
    <strong>Generated:</strong> {datetime.now().strftime('%Y-%m-%d %H:%M:%S UTC')} &nbsp;|&nbsp;
    <strong>Duration:</strong> {scan.duration:.0f}s
  </div>
</div>

<div class="stats-grid">
  <div class="stat"><div class="stat-num">{total}</div><div class="stat-label">Findings</div></div>
  <div class="stat"><div class="stat-num critical">{crits}</div><div class="stat-label">Critical</div></div>
  <div class="stat"><div class="stat-num high">{highs}</div><div class="stat-label">High</div></div>
  <div class="stat"><div class="stat-num medium">{meds}</div><div class="stat-label">Medium</div></div>
  <div class="stat"><div class="stat-num low">{lows}</div><div class="stat-label">Low</div></div>
  <div class="stat"><div class="stat-num bounty">€{bounty:,}</div><div class="stat-label">Est. Bounty</div></div>
  <div class="stat"><div class="stat-num chains-c">{len(chains)}</div><div class="stat-label">Chains</div></div>
  <div class="stat"><div class="stat-num" style="color:#94a3b8">{len(scan.subdomains)}</div><div class="stat-label">Subdomains</div></div>
</div>

<div class="row">
  <div>
{intel_html}
{findings_html}
  </div>
  <div>
    <section>
      <h2>📊 Severity Distribution</h2>
      <div class="chart-wrap">
        <canvas id="sevChart"></canvas>
      </div>
    </section>
{bounty_html}
  </div>
</div>

{chains_html}

<div class="footer">
  <p>Generated by <strong>Nexus Hunter v2</strong> — Omega Hunter + DeerFlow + Crucix</p>
  <p style="margin-top:4px">⚠️ For authorized security testing only. All findings require manual verification.</p>
</div>

<script>
const ctx = document.getElementById('sevChart').getContext('2d');
new Chart(ctx, {{
  type: 'doughnut',
  data: {{
    labels: ['Critical','High','Medium','Low'],
    datasets: [{{
      data: {chart_data},
      backgroundColor: ['#ef4444','#f97316','#eab308','#22c55e'],
      borderWidth: 0,
      hoverOffset: 6,
    }}]
  }},
  options: {{
    responsive: true,
    maintainAspectRatio: false,
    plugins: {{
      legend: {{
        position: 'bottom',
        labels: {{ color: '#94a3b8', font: {{ size: 12 }}, padding: 16 }}
      }}
    }},
    cutout: '65%',
  }}
}});
</script>
</body></html>"""
        path.write_text(html, encoding="utf-8")
        log.info("HTML report → %s", path)

    def _html_findings(self, findings: dict) -> str:
        all_items = []
        for sev in SEV_ORDER:
            for f in findings.get(sev, []):
                all_items.append((sev, f))
        if not all_items:
            return ""
        items_html = ""
        for sev, f in all_items[:60]:
            color   = SEV_COLOR.get(sev, "#6b7280")
            badge   = SEV_BADGE.get(sev, sev.upper())
            name    = f.get("type", "unknown").replace("_", " ").title()
            url     = str(f.get("url", ""))[:120]
            bounty  = f.get("bounty_est", 0)
            evidence= str(f.get("evidence", f.get("data", "")))[:200]
            items_html += f"""
<div class="finding {sev}">
  <div class="finding-title">
    <span class="finding-name">{name}</span>
    <span class="badge" style="background:{color}22;color:{color}">{badge}</span>
  </div>
  <div class="finding-url">🔗 {url}</div>
  {f'<div class="finding-evidence">{evidence}</div>' if evidence else ''}
  {f'<div class="finding-bounty">💰 Est. €{bounty:,}</div>' if bounty else ''}
</div>"""
        total = len(all_items)
        return f"""<section><h2>🔍 Findings <span style="color:var(--muted);font-size:0.85rem">({total} total)</span></h2>{items_html}</section>"""

    def _html_chains(self, chains: list) -> str:
        if not chains:
            return ""
        items = ""
        for c in chains:
            impact = c.get("impact_level", "low")
            color  = SEV_COLOR.get(impact, "#6b7280")
            full   = "✅ Full Chain" if c.get("full_chain") else f"⚠️ Partial ({int(c.get('coverage',0)*100)}%)"
            matched = "".join(f'<span class="tag">{v}</span>' for v in c.get("matched_vulns", []))
            missing = "".join(f'<span class="tag" style="background:#2d1515;color:#f87171">missing: {v}</span>'
                               for v in c.get("missing_vulns", []))
            items += f"""
<div class="chain">
  <div class="chain-title">
    <span style="color:{color}">⛓ {c['name']}</span>
    <span class="chain-coverage" style="color:{color}">{full}</span>
    <span class="chain-coverage" style="color:#fbbf24">×{c.get('bounty_mult',1.0):.1f} bounty</span>
  </div>
  <div class="chain-tags">{matched}{missing}</div>
  <div class="chain-desc">{c.get('description','')}</div>
  <div class="chain-fix">{c.get('remediation','')}</div>
</div>"""
        return f"""<section><h2>⛓ Attack Chains <span style="color:var(--muted);font-size:0.85rem">({len(chains)})</span></h2>{items}</section>"""

    def _html_bounty(self, breakdown: list) -> str:
        if not breakdown:
            return ""
        rows = ""
        for i, b in enumerate(breakdown, 1):
            sev   = b.get("sev", "info")
            color = SEV_COLOR.get(sev, "#6b7280")
            rows += f"""<tr>
<td style="color:{color};font-weight:600">{i}</td>
<td>{b.get('vuln','').replace('_',' ').title()}</td>
<td style="color:#94a3b8;font-size:0.8rem;font-family:monospace">{str(b.get('url',''))[:45]}</td>
<td style="color:#34d399;font-weight:700">€{b.get('eur',0):,}</td>
</tr>"""
        total = sum(b.get("eur", 0) for b in breakdown)
        return f"""<section>
<h2>💰 Bounty Estimate</h2>
<table>
<tr><th>#</th><th>Vulnerability</th><th>URL</th><th>Est. EUR</th></tr>
{rows}
<tr style="background:#0d2818"><td colspan="3" style="font-weight:700;color:#4ade80">TOTAL</td><td style="color:#34d399;font-weight:700">€{total:,}</td></tr>
</table>
</section>"""

    def _html_intel(self, intel: dict) -> str:
        subs  = intel.get("subdomains", [])[:15]
        techs = intel.get("technologies", [])[:12]
        ips   = intel.get("ip_addresses", [])[:6]
        certs = intel.get("certificates", {})
        if not subs and not techs:
            return ""
        sub_tags  = "".join(f'<span class="tag">{s}</span>' for s in subs)
        tech_tags = "".join(f'<span class="tag" style="background:#1e3a2e;color:#4ade80">{t}</span>' for t in techs)
        ip_tags   = "".join(f'<span class="tag" style="background:#1c1e2e;color:#818cf8">{i}</span>' for i in ips)
        more_subs = f'<span class="tag" style="color:#94a3b8">+{len(intel.get("subdomains",[]))-15} more</span>' if len(intel.get("subdomains",[])) > 15 else ""
        cert_info = f'<div class="intel-item"><h4>Certificates</h4><div class="tags"><span class="tag">{certs.get("count",0)} certs found</span></div></div>' if certs else ""
        return f"""<section>
<h2>🌐 Target Intelligence</h2>
<div class="intel-grid">
  <div class="intel-item"><h4>Technologies</h4><div class="tags">{tech_tags or '<span style="color:#6b7280">unknown</span>'}</div></div>
  <div class="intel-item"><h4>IP Addresses</h4><div class="tags">{ip_tags or '<span style="color:#6b7280">—</span>'}</div></div>
  <div class="intel-item"><h4>Subdomains ({len(intel.get('subdomains',[]))})</h4><div class="tags">{sub_tags}{more_subs}</div></div>
  {cert_info}
</div>
</section>"""

    # ── Markdown ──────────────────────────────────────────────────────────────

    def _write_markdown(self, path, target, session, platform, scan, chains, analysis):
        lines = [
            f"# Bug Bounty Report — {target}",
            "",
            f"**Platform:** {platform.upper()}  ",
            f"**Session:** `{session}`  ",
            f"**WAF:** {scan.waf_type}  ",
            f"**Scan Duration:** {scan.duration:.0f}s  ",
            f"**Date:** {datetime.now().strftime('%Y-%m-%d %H:%M')} UTC  ",
            "",
            "---",
            "",
            "## Executive Summary",
            "",
            "| Severity | Count | Est. Bounty |",
            "|----------|-------|-------------|",
        ]

        # Per-severity totals
        bounty_by_sev: Dict[str, int] = {}
        for b in analysis.get("bounty_breakdown", []):
            s = b.get("sev", "info")
            bounty_by_sev[s] = bounty_by_sev.get(s, 0) + b.get("eur", 0)

        for sev in SEV_ORDER:
            cnt = len(scan.findings.get(sev, []))
            eur = bounty_by_sev.get(sev, 0)
            lines.append(f"| {SEV_BADGE.get(sev, sev.title())} | {cnt} | €{eur:,} |")

        total_eur = analysis.get("total_bounty_eur", 0)
        lines += [
            f"| **TOTAL** | **{analysis.get('total_findings', 0)}** | **€{total_eur:,}** |",
            "",
            f"**Attack Chains Identified:** {len(chains)}  ",
            f"**Subdomains Found:** {len(scan.subdomains)}  ",
            f"**Endpoints Crawled:** {len(scan.endpoints)}  ",
            "",
            "---",
            "",
            "## Vulnerability Findings",
            "",
        ]

        for sev in SEV_ORDER:
            items = scan.findings.get(sev, [])
            if not items:
                continue
            lines.append(f"### {SEV_BADGE.get(sev, sev.title())} Findings ({len(items)})")
            lines.append("")
            for f in items:
                vuln_type = f.get("type", "unknown").replace("_", " ").title()
                url       = f.get("url", "")
                bounty    = f.get("bounty_est", 0)
                evidence  = str(f.get("evidence", ""))[:300]
                tool      = f.get("tool", "")
                cvss_base = f.get("cvss_base", "")
                cvss_vec  = f.get("cvss_vector", "")
                lines += [
                    f"#### {vuln_type}",
                    "",
                    f"**URL:** `{url}`  ",
                    f"**Severity:** {sev.upper()}  ",
                ]
                if cvss_base:
                    lines.append(f"**CVSS Score:** {cvss_base} — `{cvss_vec}`  ")
                if tool:
                    lines.append(f"**Tool:** {tool}  ")
                if bounty:
                    lines.append(f"**Estimated Bounty:** €{bounty:,}  ")
                if evidence:
                    lines += ["", "**Evidence:**", "```", evidence, "```"]
                lines += [
                    "",
                    "**Steps to Reproduce:**",
                    "1. [Add manual reproduction steps]",
                    "2. [Include curl command or browser steps]",
                    "3. [Show impact]",
                    "",
                    "**Remediation:**",
                    "> [Add specific remediation guidance]",
                    "",
                ]

        if chains:
            lines += ["---", "", "## Attack Chains", ""]
            for c in chains:
                impact  = c.get("impact_level", "").upper()
                full    = "✅ **Full Chain**" if c.get("full_chain") else f"⚠️ Partial ({int(c.get('coverage',0)*100)}%)"
                matched = ", ".join(f"`{v}`" for v in c.get("matched_vulns", []))
                lines += [
                    f"### ⛓ {c['name']}",
                    "",
                    f"**Impact:** {impact} | **Status:** {full} | **Bounty Multiplier:** ×{c.get('bounty_mult',1.0):.1f}  ",
                    f"**Matched Vulnerabilities:** {matched}  ",
                    "",
                    "**Description:**",
                    c.get("description", ""),
                    "",
                    "**Remediation:**",
                    c.get("remediation", ""),
                    "",
                ]

        if scan.subdomains:
            lines += [
                "---",
                "",
                "## Reconnaissance",
                "",
                f"**Subdomains Found ({len(scan.subdomains)}):**",
                "",
            ]
            for s in scan.subdomains[:30]:
                lines.append(f"- `{s}`")
            if len(scan.subdomains) > 30:
                lines.append(f"- *(+{len(scan.subdomains)-30} more in JSON report)*")
            lines.append("")

        lines += [
            "---",
            "",
            "*Report generated by [Nexus Hunter v2](https://github.com/nexus-hunter) — "
            "AI-Powered Bug Bounty System.*",
            "",
            "> ⚠️ All findings require manual verification before submission.",
        ]

        path.write_text("\n".join(lines), encoding="utf-8")
        log.info("Markdown report → %s", path)
