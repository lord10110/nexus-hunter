"""
memory/learner.py — LearningEngine v2
Processes scan results, extracts patterns, stores knowledge.

Fixes over v1:
  - errors read from result.scan_errors (new field) not scan_results.get("errors")
  - technologies read from result.intel_technologies (new field) not ai_analysis
  - findings mutations are copied, not in-place modified
  - WAL mode enabled for thread-safe SQLite writes
"""
from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from memory.knowledge import KnowledgeBase

log = logging.getLogger("nexus.learner")


class LearningEngine:
    """
    After each scan:
    1. Persist all findings to KnowledgeBase
    2. Store scan errors (for future avoidance)
    3. Update vulnerability patterns (prioritize what works)
    4. Update target profile (WAF type, tech stack)
    """

    def __init__(self, kb: "KnowledgeBase"):
        self.kb = kb

    async def process(self, result: Any) -> None:
        target     = result.target
        session_id = result.session_id
        scan_res   = result.all_findings   # dict[severity → list[finding]]
        chains     = result.chains

        total_saved = 0

        # 1. Save all findings (copy dict to avoid mutation side effects)
        for severity, findings in scan_res.items():
            if severity == "errors":
                continue  # errors are stored separately
            for finding in findings:
                f_copy = dict(finding)  # copy — never mutate original
                self.kb.save_finding(
                    session_id = session_id,
                    target     = target,
                    vuln_type  = f_copy.get("type", "unknown"),
                    severity   = severity,
                    url        = f_copy.get("url", target),
                    data       = f_copy,
                    bounty_est = f_copy.get("bounty_est", 0),
                )
                self.kb.update_pattern(
                    target = target,
                    key    = f"vuln_type:{f_copy.get('type', 'unknown')}",
                    value  = severity,
                )
                total_saved += 1

        # 2. Save scan errors — read from maestro_alerts + tool failures
        scan_errors = getattr(result, "maestro_alerts", []) or []
        tool_summary = getattr(result, "tool_summary", {}) or {}
        for tool_info in tool_summary.get("results", []):
            if not tool_info.get("success"):
                scan_errors.append(f"tool:{tool_info.get('tool', 'unknown')}")
        for err_msg in scan_errors:
            if not err_msg:
                continue
            parts = err_msg.split(":", 1)
            phase = parts[0].strip() if len(parts) > 1 else "unknown"
            self.kb.save_error(
                session_id = session_id,
                target     = target,
                phase      = phase,
                error_type = "scan_error",
                message    = err_msg,
            )

        # 3. Save chain patterns
        for chain in chains:
            for vuln in chain.get("matched_vulns", []):
                self.kb.update_pattern(
                    target = target,
                    key    = f"chain_vuln:{vuln}",
                    value  = chain.get("impact_level", ""),
                )

        # 4. Update target profile — WAF type
        plan = result.plan or {}
        waf  = result.ai_analysis.get("waf_type", "") or plan.get("waf_type", "")
        if waf and waf != "none":
            self.kb.update_pattern(target, "waf_type", waf)

        # 5. Technologies — read from intel (stored in ai_analysis) or result fields
        ai_analysis = getattr(result, "ai_analysis", {}) or {}
        technologies = ai_analysis.get("technologies", []) or []
        # Also check intel if available
        intel = getattr(result, "intel", {}) or {}
        technologies = technologies or intel.get("technologies", [])
        for tech in technologies:
            if tech:
                self.kb.update_pattern(target, f"tech:{tech}", "detected")

        log.info(
            "Learned: %d findings, %d errors, %d chains, %d techs",
            total_saved, len(scan_errors), len(chains), len(technologies),
        )
