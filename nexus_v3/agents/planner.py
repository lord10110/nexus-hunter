"""
agents/planner.py — AI PlannerAgent (DeerFlow-inspired)
Builds a dynamic scan strategy based on target history, past errors,
and known vulnerability patterns.
"""
from __future__ import annotations

import logging
from typing import List, Optional

log = logging.getLogger("nexus.planner")

# Priority vulnerability areas per target type (heuristic)
_TECH_VULN_MAP = {
    "wordpress":  ["sqli", "xss_stored", "auth_bypass", "rce"],
    "react":      ["xss_reflected", "cors", "jwt_attack"],
    "graphql":    ["graphql_introspection", "graphql_batch_abuse", "idor"],
    "aws":        ["ssrf_aws_metadata", "s3_misconfig", "iam_priv_esc"],
    "php":        ["sqli", "lfi", "rce", "xxe_file_read", "ssti"],
    "java":       ["xxe_file_read", "ssti", "deserialization"],
    "nginx":      ["host_header_injection", "path_traversal", "ssrf"],
    "node":       ["prototype_pollution", "ssrf", "jwt_attack"],
    "api":        ["idor", "auth_bypass", "race_condition", "mass_assignment"],
    "oauth":      ["oauth_bypass", "oauth_missing_state", "auth_bypass"],
}

# Mode → max tasks
_MODE_TASKS = {
    "quick":    10,
    "standard": 25,
    "deep":     50,
}


class PlannerAgent:

    def __init__(self, kb):
        self.kb = kb

    async def create_plan(
        self,
        target:      str,
        mode:        str,
        platform:    str,
        past_errors: List[dict],
        past_vulns:  List[dict],
    ) -> dict:
        """
        Build a scan plan:
        - Analyse past errors → skip or adjust phases
        - Use past_vulns → prioritize similar vulnerability types
        - Suggest focus areas based on URL patterns
        """
        plan = {
            "target":         target,
            "mode":           mode,
            "platform":       platform,
            "priority_areas": [],
            "skip_phases":    [],
            "tasks":          [],
            "max_tasks":      _MODE_TASKS.get(mode, 25),
            "notes":          [],
        }

        # ── Learn from past errors ─────────────────────────────────────────
        error_types = set()
        for err in past_errors:
            etype = err.get("type", "")
            error_types.add(etype)
            if "timeout" in etype:
                plan["notes"].append(f"Past timeout on {err.get('phase')} — reducing concurrency")
            if "waf_block" in etype:
                plan["notes"].append("WAF blocked past scans — enabling evasion mode")
                plan["waf_evasion"] = True

        # ── Prioritize based on past successful findings ───────────────────
        past_types = [v.get("type") for v in past_vulns if v.get("type")]
        if past_types:
            from collections import Counter
            top = Counter(past_types).most_common(5)
            plan["priority_areas"] = [t for t, _ in top]
            plan["notes"].append(
                f"Past findings: {', '.join(plan['priority_areas'])} — prioritizing similar areas"
            )

        # ── URL-pattern hints ─────────────────────────────────────────────
        target_lower = target.lower()
        for tech, vulns in _TECH_VULN_MAP.items():
            if tech in target_lower:
                for v in vulns:
                    if v not in plan["priority_areas"]:
                        plan["priority_areas"].append(v)

        # API endpoints → prioritize auth/idor
        if any(x in target_lower for x in ["/api/", "/v1/", "/v2/", "/graphql"]):
            for v in ["idor", "auth_bypass", "mass_assignment"]:
                if v not in plan["priority_areas"]:
                    plan["priority_areas"].append(v)

        # ── Build task list ───────────────────────────────────────────────
        base_tasks = [
            {"phase": "recon",     "priority": 1, "desc": "Subdomain enum + URL crawl"},
            {"phase": "secrets",   "priority": 2, "desc": "JS/secret leak detection"},
            {"phase": "waf",       "priority": 3, "desc": "WAF fingerprinting"},
            {"phase": "nuclei",    "priority": 4, "desc": "Nuclei template scan"},
            {"phase": "dalfox",    "priority": 5, "desc": "XSS scan"},
            {"phase": "subzy",     "priority": 6, "desc": "Subdomain takeover"},
            {"phase": "403bypass", "priority": 7, "desc": "403 bypass checks"},
            {"phase": "ssrf",      "priority": 8, "desc": "SSRF testing"},
            {"phase": "ssti",      "priority": 9, "desc": "Template injection"},
            {"phase": "graphql",   "priority": 10, "desc": "GraphQL testing"},
            {"phase": "oauth",     "priority": 11, "desc": "OAuth flow testing"},
            {"phase": "host_hdr",  "priority": 12, "desc": "Host header injection"},
            {"phase": "idor",      "priority": 13, "desc": "IDOR parameter fuzzing"},
            {"phase": "sqli",      "priority": 14, "desc": "SQL injection"},
            {"phase": "chain",     "priority": 15, "desc": "Vulnerability chaining"},
            {"phase": "report",    "priority": 16, "desc": "Report generation"},
        ]

        # Boost priority for focus areas
        for task in base_tasks:
            for area in plan["priority_areas"]:
                if area in task["phase"] or area in task["desc"].lower():
                    task["priority"] = max(1, task["priority"] - 5)

        base_tasks.sort(key=lambda x: x["priority"])
        plan["tasks"] = base_tasks[:plan["max_tasks"]]

        log.info("Plan ready: %d tasks, priorities: %s",
                 len(plan["tasks"]),
                 plan["priority_areas"][:3])
        return plan
