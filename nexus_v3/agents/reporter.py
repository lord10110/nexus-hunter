"""
agents/reporter.py — ReporterAgent v2
Handles post-scan reporting: AI analysis, platform submission prep, notifications.

Features:
  - AI-powered finding analysis (Claude API integration)
  - Platform submission formatting (Intigriti / YesWeHack)
  - Discord / Slack / Telegram notification dispatch
  - CVSS score estimation
  - Deduplication against known findings
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import time
from typing import List, Dict, Any, Optional, Tuple

log = logging.getLogger("nexus.reporter")

# ── CVSS base score estimations by vuln type ──────────────────────────────────

_CVSS_HINTS: Dict[str, Dict[str, Any]] = {
    "rce":                  {"base": 9.8, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
    "ssrf_aws_metadata":    {"base": 9.1, "vector": "AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N"},
    "ssti":                 {"base": 9.8, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
    "sqli":                 {"base": 9.8, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
    "xss_stored":           {"base": 8.8, "vector": "AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:N"},
    "xss_reflected":        {"base": 6.1, "vector": "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"},
    "xss_reflected_dalfox": {"base": 6.1, "vector": "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"},
    "idor":                 {"base": 8.1, "vector": "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"},
    "ssrf":                 {"base": 7.5, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
    "cors_misconfiguration":{"base": 8.1, "vector": "AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N"},
    "host_header_injection":{"base": 6.5, "vector": "AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N"},
    "open_redirect":        {"base": 6.1, "vector": "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"},
    "subdomain_takeover":   {"base": 7.5, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N"},
    "oauth_bypass":         {"base": 9.1, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"},
    "graphql_introspection":{"base": 5.3, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"},
    "secret_leak":          {"base": 9.1, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"},
    "js_secrets":           {"base": 7.5, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
    "403_bypass":           {"base": 6.5, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
    "xxe_file_read":        {"base": 8.6, "vector": "AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N"},
    "csrf":                 {"base": 6.5, "vector": "AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N"},
    "nuclei":               {"base": 5.0, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"},
    "default":              {"base": 5.0, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"},
}


class ReporterAgent:
    """
    Post-scan analysis and notification agent.
    Wraps the ReportGenerator with AI analysis, CVSS scoring,
    platform formatting, and notification dispatch.
    """

    def __init__(self):
        self._ai_enabled  = bool(os.getenv("ANTHROPIC_API_KEY"))
        self._notify_cfg  = self._load_notify_config()

    # ── Configuration ─────────────────────────────────────────────────────────

    def _load_notify_config(self) -> Dict[str, str]:
        return {
            "discord_webhook": os.getenv("NEXUS_DISCORD_WEBHOOK", ""),
            "slack_webhook":   os.getenv("NEXUS_SLACK_WEBHOOK",   ""),
            "telegram_token":  os.getenv("NEXUS_TELEGRAM_TOKEN",  ""),
            "telegram_chat":   os.getenv("NEXUS_TELEGRAM_CHAT",   ""),
        }

    # ── CVSS scoring ──────────────────────────────────────────────────────────

    def get_cvss(self, vuln_type: str) -> Tuple[float, str]:
        """Return (base_score, vector_string) for a vuln type."""
        info = _CVSS_HINTS.get(vuln_type.lower(), _CVSS_HINTS["default"])
        return info["base"], info["vector"]

    def enrich_findings_with_cvss(self, findings: Dict[str, List[dict]]) -> Dict[str, List[dict]]:
        """Add CVSS scores to all findings (in-place copy)."""
        enriched: Dict[str, List[dict]] = {}
        for sev, items in findings.items():
            enriched[sev] = []
            for f in items:
                fc = dict(f)
                score, vector = self.get_cvss(fc.get("type", ""))
                fc["cvss_base"]   = score
                fc["cvss_vector"] = vector
                enriched[sev].append(fc)
        return enriched

    # ── AI Analysis (Claude API) ──────────────────────────────────────────────

    async def ai_analyze(
        self,
        target:   str,
        findings: Dict[str, List[dict]],
        chains:   List[dict],
    ) -> Dict[str, Any]:
        """
        Use Claude API to generate:
        - Executive summary
        - Priority recommendations
        - Risk narrative
        Falls back gracefully if API unavailable.
        """
        if not self._ai_enabled:
            return self._fallback_analysis(findings, chains)

        try:
            return await self._call_claude_api(target, findings, chains)
        except Exception as exc:
            log.warning("Claude API unavailable (%s) — using fallback analysis", exc)
            return self._fallback_analysis(findings, chains)

    async def _call_claude_api(
        self,
        target:   str,
        findings: Dict[str, List[dict]],
        chains:   List[dict],
    ) -> Dict[str, Any]:
        """Call Claude API for AI-powered finding analysis."""
        import aiohttp

        # Build a condensed summary for the prompt
        summary_lines = []
        for sev in ["critical", "high", "medium", "low"]:
            items = findings.get(sev, [])
            for f in items[:5]:
                summary_lines.append(f"  [{sev.upper()}] {f.get('type','?')} at {f.get('url','?')}")

        chain_lines = [f"  - {c['name']} ({c['impact_level']})" for c in chains[:5]]

        prompt = f"""You are a senior security researcher reviewing bug bounty findings.

Target: {target}
Findings:
{chr(10).join(summary_lines) or '  (none)'}
Attack Chains:
{chr(10).join(chain_lines) or '  (none)'}

Provide a JSON response with these exact keys:
{{
  "executive_summary": "2-3 sentence overview of the security posture",
  "top_priorities": ["Priority 1", "Priority 2", "Priority 3"],
  "risk_narrative": "1-2 paragraph narrative of the most critical risk path",
  "submission_title": "Professional bug bounty report title for the highest-impact finding",
  "impact_statement": "One sentence on business impact"
}}

Respond ONLY with valid JSON, no markdown, no preamble."""

        payload = {
            "model":      "claude-sonnet-4-5",
            "max_tokens": 800,
            "messages":   [{"role": "user", "content": prompt}],
        }
        headers = {
            "Content-Type":      "application/json",
            "x-api-key":         os.getenv("ANTHROPIC_API_KEY", ""),
            "anthropic-version": "2023-06-01",
        }

        timeout = aiohttp.ClientTimeout(total=30)
        async with aiohttp.ClientSession(timeout=timeout) as s:
            async with s.post(
                "https://api.anthropic.com/v1/messages",
                json=payload, headers=headers, ssl=True,
            ) as resp:
                if resp.status != 200:
                    raise RuntimeError(f"Claude API HTTP {resp.status}")
                data = await resp.json()

        # Extract text from response
        raw = ""
        for block in data.get("content", []):
            if block.get("type") == "text":
                raw += block.get("text", "")

        # Parse JSON from response
        raw = raw.strip()
        if raw.startswith("```"):
            raw = re.sub(r"```[a-z]*\n?", "", raw).rstrip("`").strip()

        result = json.loads(raw)
        result["ai_powered"] = True
        log.info("AI analysis completed via Claude API")
        return result

    def _fallback_analysis(
        self,
        findings: Dict[str, List[dict]],
        chains:   List[dict],
    ) -> Dict[str, Any]:
        """Rule-based analysis when Claude API is unavailable."""
        crits = findings.get("critical", [])
        highs = findings.get("high", [])
        total = sum(len(v) for v in findings.values())

        top_finding = ""
        if crits:
            top_finding = crits[0].get("type", "").replace("_", " ").title()
        elif highs:
            top_finding = highs[0].get("type", "").replace("_", " ").title()

        if crits:
            risk_level = "CRITICAL — Immediate remediation required"
        elif highs:
            risk_level = "HIGH — Remediation required within 7 days"
        elif findings.get("medium"):
            risk_level = "MEDIUM — Remediation recommended within 30 days"
        else:
            risk_level = "LOW — Minor issues found"

        priorities = []
        for sev in ["critical", "high", "medium"]:
            for f in findings.get(sev, [])[:2]:
                vuln = f.get("type", "").replace("_", " ").title()
                url  = f.get("url", "")[:60]
                priorities.append(f"Fix {vuln} at {url}")
        if not priorities:
            priorities = ["No critical issues — continue monitoring"]

        full_chains = [c for c in chains if c.get("full_chain")]
        chain_note  = (
            f" Additionally, {len(full_chains)} complete attack chain(s) were identified."
            if full_chains else ""
        )

        return {
            "executive_summary": (
                f"Security assessment of the target identified {total} findings. "
                f"Risk level: {risk_level}."
                f"{chain_note}"
            ),
            "top_priorities": priorities[:3] or ["No high-priority issues"],
            "risk_narrative": (
                f"The most critical issue identified is {top_finding}. "
                f"This represents a significant security risk that should be addressed immediately. "
                f"Refer to the findings section for detailed remediation guidance."
            ) if top_finding else "No critical vulnerabilities identified in this scan.",
            "submission_title": (
                f"{top_finding} — {crits[0].get('url','')}"
                if crits else (f"{top_finding} — Impact Analysis" if top_finding else "Security Assessment")
            ),
            "impact_statement": (
                "This vulnerability could lead to unauthorized access to sensitive data or system compromise."
                if crits or highs else "Low-severity issues with limited immediate business impact."
            ),
            "ai_powered": False,
        }

    # ── Platform formatting ───────────────────────────────────────────────────

    def format_for_intigriti(self, finding: dict, chain: Optional[dict] = None) -> str:
        """Format a finding for Intigriti submission."""
        vuln_type = finding.get("type", "unknown").replace("_", " ").title()
        url       = finding.get("url", "")
        evidence  = finding.get("evidence", finding.get("data", ""))
        bounty    = finding.get("bounty_est", 0)
        cvss_b    = finding.get("cvss_base", 0)
        cvss_v    = finding.get("cvss_vector", "")
        poc       = finding.get("poc_hint", "")

        chain_section = ""
        if chain:
            chain_section = f"""
## Attack Chain: {chain['name']}
{chain.get('description', '')}
"""

        return f"""# {vuln_type}

## Summary
**Vulnerability:** {vuln_type}
**Affected URL:** `{url}`
**CVSS Score:** {cvss_b} ({cvss_v})
**Estimated Bounty:** €{bounty:,}
{chain_section}
## Steps to Reproduce
1. Navigate to: `{url}`
2. [Add specific reproduction steps]
3. Observe: [Describe the vulnerable behavior]

## Proof of Concept
```
{poc or 'See evidence below'}
```

## Evidence
```
{str(evidence)[:1000] if evidence else 'No evidence captured — manual verification required'}
```

## Impact
[Describe the business impact of this vulnerability]

## Remediation
{finding.get('remediation', 'Apply security best practices for this vulnerability type.')}

---
*Discovered by Nexus Hunter v2 — Requires manual verification before submission.*
"""

    def format_for_yeswehack(self, finding: dict) -> str:
        """Format a finding for YesWeHack submission."""
        vuln_type = finding.get("type", "unknown").replace("_", " ").title()
        url       = finding.get("url", "")
        cvss_b    = finding.get("cvss_base", 0)

        # YesWeHack uses a specific severity mapping
        sev_map = {
            "critical": "Critical", "high": "High",
            "medium": "Medium",     "low": "Low", "info": "Informational"
        }
        sev = sev_map.get(finding.get("severity", "info"), "Low")

        return f"""**Title:** {vuln_type} on {url}

**Severity:** {sev}
**CVSS:** {cvss_b}
**Category:** [Select from YesWeHack dropdown]

**Description:**
{finding.get('evidence', 'See evidence below')}

**Reproduction Steps:**
1. [Step 1]
2. [Step 2]

**Impact:**
[Describe the impact]

**Fix:**
[Describe the fix]
"""

    # ── Notifications ─────────────────────────────────────────────────────────

    async def notify(
        self,
        target:   str,
        findings: Dict[str, List[dict]],
        chains:   List[dict],
        bounty:   int,
    ) -> Dict[str, bool]:
        """Send notifications to configured channels. Returns {channel: success}."""
        if not any(self._notify_cfg.values()):
            log.debug("No notification channels configured")
            return {}

        crits = len(findings.get("critical", []))
        highs = len(findings.get("high", []))
        total = sum(len(v) for v in findings.values())
        full_chains = sum(1 for c in chains if c.get("full_chain"))

        # Only notify if there are meaningful findings
        if total == 0:
            return {}

        message = (
            f"🎯 **Nexus Hunter** — Scan Complete\n"
            f"**Target:** {target}\n"
            f"**Findings:** {total} total ({crits} critical, {highs} high)\n"
            f"**Chains:** {len(chains)} ({full_chains} full)\n"
            f"**Est. Bounty:** €{bounty:,}\n"
        )
        if crits > 0:
            top_types = ", ".join(set(f.get("type","?") for f in findings.get("critical",[])))
            message += f"**Critical:** {top_types}\n"

        results: Dict[str, bool] = {}
        tasks = []

        if self._notify_cfg["discord_webhook"]:
            tasks.append(("discord", self._notify_discord(message)))
        if self._notify_cfg["slack_webhook"]:
            tasks.append(("slack", self._notify_slack(message)))
        if self._notify_cfg["telegram_token"] and self._notify_cfg["telegram_chat"]:
            tasks.append(("telegram", self._notify_telegram(message)))

        for channel, coro in tasks:
            try:
                ok = await coro
                results[channel] = ok
                if ok:
                    log.info("Notification sent → %s", channel)
            except Exception as exc:
                log.warning("Notification failed (%s): %s", channel, exc)
                results[channel] = False

        return results

    async def _notify_discord(self, message: str) -> bool:
        try:
            import aiohttp
            webhook = self._notify_cfg["discord_webhook"]
            async with aiohttp.ClientSession() as s:
                async with s.post(
                    webhook,
                    json={"content": message, "username": "Nexus Hunter"},
                    timeout=aiohttp.ClientTimeout(total=10),
                ) as r:
                    return r.status in (200, 204)
        except Exception:
            return False

    async def _notify_slack(self, message: str) -> bool:
        try:
            import aiohttp
            webhook = self._notify_cfg["slack_webhook"]
            async with aiohttp.ClientSession() as s:
                async with s.post(
                    webhook,
                    json={"text": message},
                    timeout=aiohttp.ClientTimeout(total=10),
                ) as r:
                    return r.status == 200
        except Exception:
            return False

    async def _notify_telegram(self, message: str) -> bool:
        try:
            import aiohttp
            token   = self._notify_cfg["telegram_token"]
            chat_id = self._notify_cfg["telegram_chat"]
            # Convert markdown to Telegram-compatible
            tg_msg  = message.replace("**", "*")
            url     = f"https://api.telegram.org/bot{token}/sendMessage"
            async with aiohttp.ClientSession() as s:
                async with s.post(
                    url,
                    json={
                        "chat_id":    chat_id,
                        "text":       tg_msg,
                        "parse_mode": "Markdown",
                    },
                    timeout=aiohttp.ClientTimeout(total=10),
                ) as r:
                    return r.status == 200
        except Exception:
            return False
