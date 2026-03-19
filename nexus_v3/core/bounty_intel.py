"""
core/bounty_intel.py — Bounty estimation engine (from Omega Hunter v5)
Supports Intigriti, YesWeHack, HackerOne, Bugcrowd.
"""
from __future__ import annotations
from enum import Enum
from typing import Optional


class Platform(Enum):
    INTIGRITI = "intigriti"
    YESWEHACK = "yeswehack"
    HACKERONE = "hackerone"
    BUGCROWD  = "bugcrowd"
    PRIVATE   = "private"


# EUR bounty table — low/mid/high per vulnerability type per platform
BOUNTY_TABLE = {
    "intigriti": {
        "xss_reflected":         {"low": 150,   "mid": 400,    "high": 1_200},
        "xss_stored":            {"low": 400,   "mid": 1_200,  "high": 5_000},
        "idor":                  {"low": 300,   "mid": 1_000,  "high": 5_000},
        "sqli":                  {"low": 500,   "mid": 2_000,  "high": 8_000},
        "ssrf":                  {"low": 500,   "mid": 2_500,  "high": 8_000},
        "ssrf_aws_metadata":     {"low": 2_000, "mid": 8_000,  "high": 25_000},
        "rce":                   {"low": 3_000, "mid": 10_000, "high": 50_000},
        "auth_bypass":           {"low": 500,   "mid": 2_000,  "high": 10_000},
        "ssti":                  {"low": 500,   "mid": 2_000,  "high": 8_000},
        "xxe_file_read":         {"low": 300,   "mid": 1_200,  "high": 5_000},
        "xxe_ssrf_via_xxe":      {"low": 500,   "mid": 2_500,  "high": 8_000},
        "subdomain_takeover":    {"low": 150,   "mid": 500,    "high": 1_500},
        "csrf":                  {"low": 100,   "mid": 300,    "high": 800},
        "open_redirect":         {"low": 50,    "mid": 150,    "high": 400},
        "host_header_injection": {"low": 200,   "mid": 800,    "high": 3_000},
        "jwt_attack":            {"low": 300,   "mid": 1_500,  "high": 6_000},
        "oauth_bypass":          {"low": 800,   "mid": 3_000,  "high": 10_000},
        "graphql_introspection": {"low": 50,    "mid": 150,    "high": 500},
        "business_logic":        {"low": 200,   "mid": 1_000,  "high": 4_000},
        "js_secrets":            {"low": 200,   "mid": 800,    "high": 3_000},
        "secret_leak":           {"low": 500,   "mid": 2_000,  "high": 8_000},
        "403_bypass":            {"low": 50,    "mid": 200,    "high": 600},
        "nuclei":                {"low": 100,   "mid": 500,    "high": 2_000},
        "xss_reflected_dalfox":  {"low": 150,   "mid": 400,    "high": 1_200},
        "default":               {"low": 50,    "mid": 200,    "high": 800},
    },
    "yeswehack": {
        "xss_reflected":         {"low": 100,   "mid": 300,    "high": 800},
        "xss_stored":            {"low": 300,   "mid": 800,    "high": 3_000},
        "idor":                  {"low": 200,   "mid": 700,    "high": 3_000},
        "sqli":                  {"low": 300,   "mid": 1_200,  "high": 5_000},
        "ssrf":                  {"low": 300,   "mid": 1_500,  "high": 5_000},
        "ssrf_aws_metadata":     {"low": 1_500, "mid": 5_000,  "high": 15_000},
        "rce":                   {"low": 2_000, "mid": 7_000,  "high": 30_000},
        "auth_bypass":           {"low": 300,   "mid": 1_200,  "high": 6_000},
        "ssti":                  {"low": 300,   "mid": 1_200,  "high": 5_000},
        "subdomain_takeover":    {"low": 100,   "mid": 350,    "high": 1_200},
        "js_secrets":            {"low": 150,   "mid": 600,    "high": 2_500},
        "secret_leak":           {"low": 300,   "mid": 1_500,  "high": 6_000},
        "default":               {"low": 30,    "mid": 150,    "high": 600},
    },
    "hackerone": {
        "rce":                   {"low": 5_000, "mid": 15_000, "high": 100_000},
        "sqli":                  {"low": 1_000, "mid": 3_000,  "high": 10_000},
        "ssrf_aws_metadata":     {"low": 3_000, "mid": 10_000, "high": 30_000},
        "xss_stored":            {"low": 500,   "mid": 2_000,  "high": 8_000},
        "idor":                  {"low": 500,   "mid": 2_000,  "high": 8_000},
        "default":               {"low": 100,   "mid": 500,    "high": 2_000},
    },
    "bugcrowd": {
        "rce":                   {"low": 2_000, "mid": 8_000,  "high": 40_000},
        "sqli":                  {"low": 500,   "mid": 2_000,  "high": 7_000},
        "xss_stored":            {"low": 300,   "mid": 1_000,  "high": 4_000},
        "default":               {"low": 75,    "mid": 300,    "high": 1_000},
    },
}

# Severity → tier mapping
SEV_TO_TIER = {
    "critical": "high",
    "high":     "high",
    "medium":   "mid",
    "low":      "low",
    "info":     "low",
}


class BountyIntel:

    def __init__(self, platform: Platform):
        self.platform = platform
        self.table = BOUNTY_TABLE.get(platform.value, BOUNTY_TABLE["intigriti"])

    def estimate(self, vuln_type: str, severity: str, context: Optional[dict] = None) -> int:
        vuln_key = vuln_type.lower().replace("-", "_").replace(" ", "_")
        rates = self.table.get(vuln_key) or self.table.get("default", {"low": 50, "mid": 200, "high": 500})
        tier  = SEV_TO_TIER.get(severity.lower(), "mid")
        base  = rates[tier]

        # Multipliers based on context
        mult = 1.0
        if context:
            # Chain bonus
            if context.get("chained"):
                mult *= 1.5
            # Authenticated endpoint bonus
            if context.get("authenticated"):
                mult *= 1.3
            # WAF bypass bonus
            if context.get("waf_bypassed"):
                mult *= 1.2

        return int(base * mult)

    def format_report_section(self, findings: list) -> str:
        lines = [f"Platform: {self.platform.value.upper()}\n"]
        total = 0
        for f in findings:
            est = self.estimate(f.get("type", ""), f.get("severity", "info"), f)
            total += est
            lines.append(f"  • {f.get('type','unknown')} @ {f.get('url','')} → €{est:,}")
        lines.append(f"\n  TOTAL ESTIMATED: €{total:,}")
        return "\n".join(lines)
