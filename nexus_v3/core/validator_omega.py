"""
core/validator_omega.py — OMEGA Dual Validator v4.0
=====================================================
Two-stage validation to minimize false positives:

Stage 1: Original FindingValidator (from v3.1)
  - Per-type re-testing (SSRF, SSTI, XSS, CORS, etc.)
  - Confidence scoring (0.0-1.0)
  - REJECTED findings filtered out

Stage 2: 4-Gate Validator (new in v4.0)
  - Gate 1: Scope validation (is URL in authorized scope?)
  - Gate 2: Duplicate check (already reported?)
  - Gate 3: AI false-positive filter (Layer 1 AI quick check)
  - Gate 4: Evidence quality check (sufficient proof?)

Only findings that pass BOTH stages enter the final report.
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
from typing import Dict, List, Optional, Tuple, TYPE_CHECKING

if TYPE_CHECKING:
    from agents.ai_omega import OmegaAIEngine
    from memory.knowledge import KnowledgeBase

log = logging.getLogger("nexus.validator_omega")


class FourGateValidator:
    """
    Secondary validation layer with 4 gates.
    Each finding must pass all 4 gates to be included.
    """

    def __init__(self, target_domain: str,
                 knowledge_base: "KnowledgeBase" = None,
                 ai_engine: "OmegaAIEngine" = None,
                 platform: str = "intigriti"):
        self.domain = target_domain
        self.kb = knowledge_base
        self.ai = ai_engine
        self.platform = platform
        self._stats = {
            "total": 0,
            "passed": 0,
            "gate1_scope_fail": 0,
            "gate2_duplicate_fail": 0,
            "gate3_ai_fp_fail": 0,
            "gate4_evidence_fail": 0,
        }

    async def validate_all(
        self,
        findings: Dict[str, List[dict]],
    ) -> Dict[str, List[dict]]:
        """
        Run all findings through 4-Gate validation.
        Returns only findings that pass all gates.
        """
        validated: Dict[str, List[dict]] = {
            "critical": [], "high": [], "medium": [], "low": [], "info": []
        }

        for sev, items in findings.items():
            for f in items:
                self._stats["total"] += 1

                # Gate 1: Scope validation
                if not self._gate1_scope(f):
                    self._stats["gate1_scope_fail"] += 1
                    log.debug("[4GATE] Scope fail: %s at %s",
                             f.get("type", "?"), f.get("url", "?")[:60])
                    continue

                # Gate 2: Duplicate check
                if not self._gate2_duplicate(f):
                    self._stats["gate2_duplicate_fail"] += 1
                    log.debug("[4GATE] Duplicate: %s at %s",
                             f.get("type", "?"), f.get("url", "?")[:60])
                    continue

                # Gate 3: AI false-positive filter (async)
                if not await self._gate3_ai_fp(f):
                    self._stats["gate3_ai_fp_fail"] += 1
                    log.info("[4GATE] AI flagged FP: %s at %s",
                            f.get("type", "?"), f.get("url", "?")[:60])
                    continue

                # Gate 4: Evidence quality
                if not self._gate4_evidence(f):
                    self._stats["gate4_evidence_fail"] += 1
                    log.debug("[4GATE] Weak evidence: %s at %s",
                             f.get("type", "?"), f.get("url", "?")[:60])
                    continue

                # Passed all gates
                f["four_gate"] = "passed"
                self._stats["passed"] += 1
                validated[sev].append(f)

        log.info("[4GATE] Results: %d total | %d passed | "
                 "scope=%d dup=%d ai_fp=%d evidence=%d filtered",
                 self._stats["total"], self._stats["passed"],
                 self._stats["gate1_scope_fail"],
                 self._stats["gate2_duplicate_fail"],
                 self._stats["gate3_ai_fp_fail"],
                 self._stats["gate4_evidence_fail"])

        return validated

    # ── Gate 1: Scope ─────────────────────────────────────────────────────────

    def _gate1_scope(self, finding: dict) -> bool:
        """
        Verify the finding URL is within the authorized target scope.
        Prevents accidental out-of-scope submissions.
        """
        url = finding.get("url", "")
        if not url:
            return True  # No URL = internal finding, let it through

        # Extract domain from finding URL
        try:
            domain_match = re.search(r'https?://([^/:?#]+)', url)
            if not domain_match:
                return True  # Non-HTTP finding
            finding_domain = domain_match.group(1).lower()
        except Exception:
            return True

        # Must be under the target domain
        target = self.domain.lower()
        if finding_domain == target or finding_domain.endswith("." + target):
            return True

        # Special case: localhost/internal IPs used in SSRF testing
        if any(p in finding_domain for p in
               ["127.0.0.1", "localhost", "169.254.169.254",
                "0.0.0.0", "internal", "probe"]):
            return True

        return False

    # ── Gate 2: Duplicate ─────────────────────────────────────────────────────

    def _gate2_duplicate(self, finding: dict) -> bool:
        """
        Check against KnowledgeBase for previously reported findings.
        Prevents re-submission of known issues.
        """
        if not self.kb:
            return True  # No KB available, skip check

        try:
            is_dup = self.kb.is_duplicate(
                self.domain,
                finding.get("type", "unknown"),
                finding.get("url", ""),
            )
            return not is_dup
        except Exception:
            return True  # On error, let it through

    # ── Gate 3: AI False-Positive Filter ──────────────────────────────────────

    async def _gate3_ai_fp(self, finding: dict) -> bool:
        """
        Quick AI check for false positives using Layer 1 (free/cheap).
        Only applied to medium+ severity findings.
        """
        if not self.ai:
            return True  # No AI, skip

        severity = finding.get("severity", "info").lower()
        if severity in ("low", "info"):
            return True  # Don't waste AI on low/info

        try:
            result = await self.ai.layer1_classify(finding, finding.get("type", ""))
            analysis = result.get("analysis", "").lower()

            # Check if AI thinks it's a false positive
            fp_indicators = [
                "false positive", "not a vulnerability", "benign",
                "not exploitable", "likely safe", "no impact",
                "false alarm", "not a real", "no risk",
            ]
            fp_score = sum(1 for ind in fp_indicators if ind in analysis)

            if fp_score >= 2:
                finding["ai_fp_reason"] = analysis[:200]
                return False

            return True
        except Exception as e:
            log.debug(f"[4GATE] AI check failed: {e}")
            return True  # On error, let it through

    # ── Gate 4: Evidence Quality ──────────────────────────────────────────────

    def _gate4_evidence(self, finding: dict) -> bool:
        """
        Check that finding has sufficient evidence for a valid report.
        Platform submissions without evidence get rejected.
        """
        ftype = finding.get("type", "").lower()
        evidence = str(finding.get("evidence", ""))
        data = str(finding.get("data", ""))
        payload = str(finding.get("payload", ""))
        url = finding.get("url", "")

        # Combined evidence length
        total_evidence = len(evidence) + len(data) + len(payload)

        # Minimum evidence requirements by severity
        severity = finding.get("severity", "info").lower()

        if severity == "critical":
            # Critical needs strong evidence
            if total_evidence < 20:
                return False
            # Must have a URL
            if not url:
                return False
            return True

        elif severity == "high":
            if total_evidence < 15:
                return False
            return True

        elif severity == "medium":
            if total_evidence < 10:
                return False
            return True

        # Low/info — minimal requirements
        return True

    # ── Stats ─────────────────────────────────────────────────────────────────

    def stats(self) -> Dict:
        return dict(self._stats)

    def summary_line(self) -> str:
        s = self._stats
        return (f"4-Gate: {s['total']} total | {s['passed']} passed | "
                f"scope={s['gate1_scope_fail']} dup={s['gate2_duplicate_fail']} "
                f"ai_fp={s['gate3_ai_fp_fail']} evidence={s['gate4_evidence_fail']} filtered")


# ══════════════════════════════════════════════════════════════════════════════
# Dual Validator — combines both stages
# ══════════════════════════════════════════════════════════════════════════════

class OmegaDualValidator:
    """
    Two-stage validation pipeline:
      Stage 1: FindingValidator (re-test based, from v3.1)
      Stage 2: FourGateValidator (scope/dup/AI/evidence)

    Usage:
        dual = OmegaDualValidator(domain, kb, ai, platform)
        validated = await dual.validate(all_findings)
    """

    def __init__(self, target_domain: str,
                 knowledge_base: "KnowledgeBase" = None,
                 ai_engine: "OmegaAIEngine" = None,
                 platform: str = "intigriti"):
        from core.validator import FindingValidator
        self.stage1 = FindingValidator()
        self.stage2 = FourGateValidator(
            target_domain=target_domain,
            knowledge_base=knowledge_base,
            ai_engine=ai_engine,
            platform=platform,
        )

    async def validate(
        self,
        findings: Dict[str, List[dict]],
    ) -> Dict[str, List[dict]]:
        """
        Run findings through both validation stages.
        Stage 1 → Stage 2 → Final validated findings.
        """
        log.info("[DUAL-VALIDATOR] Stage 1: Re-test validation ...")
        stage1_result = await self.stage1.validate_all(findings)

        s1_total = sum(len(v) for v in stage1_result.values())
        log.info("[DUAL-VALIDATOR] Stage 1 passed: %d findings", s1_total)
        log.info("[DUAL-VALIDATOR] %s", self.stage1.summary_line())

        log.info("[DUAL-VALIDATOR] Stage 2: 4-Gate validation ...")
        stage2_result = await self.stage2.validate_all(stage1_result)

        s2_total = sum(len(v) for v in stage2_result.values())
        log.info("[DUAL-VALIDATOR] Stage 2 passed: %d findings", s2_total)
        log.info("[DUAL-VALIDATOR] %s", self.stage2.summary_line())

        original_total = sum(len(v) for v in findings.values())
        filtered = original_total - s2_total
        log.info("[DUAL-VALIDATOR] Final: %d/%d findings passed (filtered %d)",
                 s2_total, original_total, filtered)

        return stage2_result

    def stats(self) -> Dict:
        return {
            "stage1": self.stage1.stats(),
            "stage2": self.stage2.stats(),
        }

    def summary_line(self) -> str:
        return (f"Dual Validator: "
                f"S1({self.stage1.summary_line()}) → "
                f"S2({self.stage2.summary_line()})")
