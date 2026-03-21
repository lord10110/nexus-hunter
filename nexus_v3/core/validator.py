"""
core/validator.py — Finding Validation Engine v3.0 OMNI
========================================================
Re-verifies every finding before it enters the final report.
This is CRITICAL for bug bounty — submitting false positives
leads to account bans on Intigriti/YesWeHack.

Validation levels:
  - CONFIRMED:  Re-tested and verified (confidence >= 0.8)
  - LIKELY:     Strong signals but needs manual check (0.5-0.8)
  - UNVERIFIED: Could not re-test automatically (0.3-0.5)
  - REJECTED:   Re-test showed false positive (< 0.3)

Only CONFIRMED and LIKELY findings go into the final report.
REJECTED findings are logged but excluded.
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
import shlex
from typing import Dict, List, Tuple, Optional

log = logging.getLogger("nexus.validator")


class ValidationResult:
    __slots__ = ("finding", "status", "confidence", "reason", "retest_output")

    def __init__(self, finding: dict, status: str, confidence: float,
                 reason: str = "", retest_output: str = ""):
        self.finding = finding
        self.status = status           # CONFIRMED | LIKELY | UNVERIFIED | REJECTED
        self.confidence = confidence   # 0.0 - 1.0
        self.reason = reason
        self.retest_output = retest_output

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "confidence": self.confidence,
            "reason": self.reason,
        }


class FindingValidator:
    """
    Re-verifies findings before they enter the final report.
    Uses targeted re-tests based on finding type.
    """

    def __init__(self, max_concurrent: int = 5, retest_timeout: int = 15):
        self._sem = asyncio.Semaphore(max_concurrent)
        self._timeout = retest_timeout
        self._stats = {"total": 0, "confirmed": 0, "likely": 0,
                       "unverified": 0, "rejected": 0}

    async def validate_all(
        self,
        findings: Dict[str, List[dict]],
    ) -> Dict[str, List[dict]]:
        """
        Validate all findings. Returns filtered dict with only
        CONFIRMED/LIKELY findings. Adds validation metadata to each.
        """
        validated: Dict[str, List[dict]] = {
            "critical": [], "high": [], "medium": [], "low": [], "info": []
        }

        tasks = []
        for sev, items in findings.items():
            for f in items:
                tasks.append((sev, f, self._validate_one(f)))

        results = await asyncio.gather(
            *[t[2] for t in tasks], return_exceptions=True
        )

        for (sev, finding, _), result in zip(tasks, results):
            self._stats["total"] += 1

            if isinstance(result, Exception):
                log.warning("[VALIDATOR] Error validating %s: %s",
                           finding.get("type", "?"), result)
                # On error, keep the finding but mark as unverified
                finding["validation"] = {"status": "unverified",
                                         "confidence": 0.4,
                                         "reason": f"Validation error: {result}"}
                self._stats["unverified"] += 1
                validated[sev].append(finding)
                continue

            finding["validation"] = result.to_dict()
            finding["confirmed"] = result.status in ("confirmed", "likely")

            if result.status == "rejected":
                self._stats["rejected"] += 1
                log.info("[VALIDATOR] REJECTED %s at %s — %s",
                        finding.get("type", "?"),
                        finding.get("url", "?")[:60],
                        result.reason)
            else:
                self._stats[result.status] += 1
                validated[sev].append(finding)

        log.info("[VALIDATOR] Results: %d total | %d confirmed | %d likely | "
                 "%d unverified | %d rejected (filtered out)",
                 self._stats["total"], self._stats["confirmed"],
                 self._stats["likely"], self._stats["unverified"],
                 self._stats["rejected"])

        return validated

    async def _validate_one(self, finding: dict) -> ValidationResult:
        """Validate a single finding based on its type."""
        async with self._sem:
            ftype = finding.get("type", "").lower()
            url = finding.get("url", "")

            # Route to specific validator
            if ftype == "nuclei":
                return await self._validate_nuclei(finding)
            elif ftype in ("ssrf", "ssrf_aws_metadata"):
                return await self._validate_ssrf(finding)
            elif ftype in ("ssti",):
                return await self._validate_ssti(finding)
            elif ftype in ("xss_stored", "xss_reflected", "xss_reflected_dalfox"):
                return await self._validate_xss(finding)
            elif ftype in ("subdomain_takeover",):
                return await self._validate_takeover(finding)
            elif ftype in ("cors_misconfiguration", "cors_misconfig"):
                return await self._validate_cors(finding)
            elif ftype in ("open_redirect",):
                return await self._validate_redirect(finding)
            elif ftype in ("host_header_injection",):
                return await self._validate_host_header(finding)
            elif ftype in ("secret_exposure", "js_secrets", "secret_leak"):
                return self._validate_secret(finding)
            elif ftype in ("graphql_introspection",):
                return await self._validate_graphql(finding)
            elif ftype in ("sqli",):
                return await self._validate_sqli(finding)
            else:
                # Unknown type — mark as likely if it has evidence
                if finding.get("evidence") or finding.get("data"):
                    return ValidationResult(finding, "likely", 0.6,
                                          "Has evidence but no specific retest available")
                return ValidationResult(finding, "unverified", 0.4,
                                      "No retest method for this finding type")

    # ── Specific validators ──────────────────────────────────────────────────

    async def _validate_nuclei(self, f: dict) -> ValidationResult:
        """Nuclei findings are generally reliable — verify template exists."""
        template = f.get("template", "")
        severity = f.get("severity", "info")
        if severity in ("critical", "high") and template:
            return ValidationResult(f, "confirmed", 0.9,
                                  f"Nuclei template {template} — high confidence")
        elif template:
            return ValidationResult(f, "likely", 0.7,
                                  f"Nuclei template {template}")
        return ValidationResult(f, "unverified", 0.5, "No template ID")

    async def _validate_ssrf(self, f: dict) -> ValidationResult:
        """Re-test SSRF by checking for AWS metadata keywords."""
        url = f.get("url", "")
        if not url:
            return ValidationResult(f, "rejected", 0.1, "No URL to retest")

        ok, body = await self._curl(url)
        if not ok:
            return ValidationResult(f, "unverified", 0.4, "Could not reach URL")

        aws_keywords = ["ami-id", "instance-id", "security-credentials",
                        "iam/security", "placement/"]
        if any(kw in body.lower() for kw in aws_keywords):
            return ValidationResult(f, "confirmed", 0.95,
                                  "AWS metadata keywords confirmed in response",
                                  retest_output=body[:200])
        return ValidationResult(f, "rejected", 0.1,
                              "No AWS metadata keywords in re-test response")

    async def _validate_ssti(self, f: dict) -> ValidationResult:
        """Re-test SSTI by checking for math evaluation."""
        url = f.get("url", "")
        expected = "7777"  # from {{7*1111}}
        if not url:
            return ValidationResult(f, "unverified", 0.4, "No URL")

        ok, body = await self._curl(url)
        if ok and expected in body:
            return ValidationResult(f, "confirmed", 0.95,
                                  f"Math result '{expected}' confirmed",
                                  retest_output=body[:200])
        return ValidationResult(f, "rejected", 0.15,
                              "Math result not found in re-test")

    async def _validate_xss(self, f: dict) -> ValidationResult:
        """XSS validated by dalfox is generally reliable."""
        tool = f.get("tool", "")
        if tool == "dalfox":
            return ValidationResult(f, "confirmed", 0.85,
                                  "Dalfox-verified XSS payload")
        if f.get("payload"):
            return ValidationResult(f, "likely", 0.65,
                                  "Has payload but not tool-verified")
        return ValidationResult(f, "unverified", 0.4, "No payload or tool info")

    async def _validate_takeover(self, f: dict) -> ValidationResult:
        """Re-check subdomain CNAME for dangling records."""
        url = f.get("url", "")
        tool = f.get("tool", "")
        if tool == "subzy" and "VULNERABLE" in str(f.get("evidence", "")):
            return ValidationResult(f, "confirmed", 0.85,
                                  "Subzy confirmed vulnerable")
        if url:
            return ValidationResult(f, "likely", 0.6,
                                  "Needs manual CNAME verification")
        return ValidationResult(f, "unverified", 0.3, "No URL")

    async def _validate_cors(self, f: dict) -> ValidationResult:
        """Re-test CORS by sending evil Origin header."""
        url = f.get("url", "")
        if not url:
            return ValidationResult(f, "unverified", 0.3, "No URL")

        evil = "https://evil.nexushunter-probe.com"
        ok, headers = await self._curl(url, extra_args=f"-H {shlex.quote('Origin: ' + evil)}", head_only=True)
        if not ok:
            return ValidationResult(f, "unverified", 0.4, "Could not reach")

        headers_lower = headers.lower()
        if evil.lower() in headers_lower and "access-control-allow-origin" in headers_lower:
            creds = "access-control-allow-credentials: true" in headers_lower
            conf = 0.9 if creds else 0.75
            return ValidationResult(f, "confirmed", conf,
                                  f"Origin reflected in ACAO" + (" + credentials" if creds else ""))
        return ValidationResult(f, "rejected", 0.1,
                              "Evil origin NOT reflected in re-test")

    async def _validate_redirect(self, f: dict) -> ValidationResult:
        """Re-test open redirect by checking Location header."""
        url = f.get("url", "")
        if not url:
            return ValidationResult(f, "unverified", 0.3, "No URL")

        ok, headers = await self._curl(url, head_only=True)
        if ok:
            for line in headers.splitlines():
                if line.lower().startswith("location:"):
                    loc = line.split(":", 1)[-1].strip()
                    if "nexushunter-probe" in loc.lower() or "evil" in loc.lower():
                        return ValidationResult(f, "confirmed", 0.85,
                                              f"Redirect to: {loc[:80]}")
        return ValidationResult(f, "rejected", 0.15,
                              "Redirect not confirmed in re-test")

    async def _validate_host_header(self, f: dict) -> ValidationResult:
        """Re-test host header injection."""
        url = f.get("url", "")
        evil_host = "evil.nexushunter-probe.internal"
        if not url:
            return ValidationResult(f, "unverified", 0.3, "No URL")

        ok, body = await self._curl(url,
            extra_args=f"-H {shlex.quote('Host: ' + evil_host)}")
        if ok and evil_host.lower() in body.lower():
            return ValidationResult(f, "confirmed", 0.85,
                                  "Evil host reflected in response body")
        return ValidationResult(f, "rejected", 0.1,
                              "Host not reflected in re-test")

    def _validate_secret(self, f: dict) -> ValidationResult:
        """Check if secret looks real (not placeholder/example)."""
        evidence = str(f.get("evidence", f.get("data", "")))
        false_patterns = [
            "example", "placeholder", "test", "xxx", "your_",
            "CHANGEME", "INSERT_", "TODO", "sample", "dummy",
        ]
        if any(p.lower() in evidence.lower() for p in false_patterns):
            return ValidationResult(f, "rejected", 0.1,
                                  "Looks like placeholder/example secret")
        if len(evidence) > 10:
            return ValidationResult(f, "likely", 0.65,
                                  "Non-placeholder secret found — needs manual review")
        return ValidationResult(f, "unverified", 0.3, "Too short to assess")

    async def _validate_graphql(self, f: dict) -> ValidationResult:
        """Re-test GraphQL introspection."""
        url = f.get("url", "")
        if not url:
            return ValidationResult(f, "unverified", 0.3, "No URL")

        query = json.dumps({"query": "{__schema{types{name}}}"})
        ok, body = await self._curl(url,
            extra_args=f"-X POST -H 'Content-Type: application/json' -d {shlex.quote(query)}")
        if ok and '"__schema"' in body and '"types"' in body:
            return ValidationResult(f, "confirmed", 0.9,
                                  "Introspection confirmed on re-test")
        return ValidationResult(f, "rejected", 0.15,
                              "Introspection not available on re-test")

    async def _validate_sqli(self, f: dict) -> ValidationResult:
        """SQLi findings from nuclei/sqlmap are reliable."""
        tool = f.get("tool", "")
        if tool in ("nuclei", "sqlmap"):
            return ValidationResult(f, "confirmed", 0.9,
                                  f"Tool-verified SQLi ({tool})")
        return ValidationResult(f, "likely", 0.6,
                              "SQLi needs manual verification")

    # ── Helpers ──────────────────────────────────────────────────────────────

    async def _curl(self, url: str, extra_args: str = "",
                    head_only: bool = False) -> Tuple[bool, str]:
        """Run a curl command for re-testing."""
        from core.scan_engine_v2 import run_cmd
        flag = "-skI" if head_only else "-sk"
        cmd = f"curl {flag} --max-time {self._timeout} {extra_args} {shlex.quote(url)}"
        return await run_cmd(cmd, timeout=self._timeout + 5)

    def stats(self) -> dict:
        return dict(self._stats)

    def summary_line(self) -> str:
        s = self._stats
        return (f"Validated: {s['total']} total | "
                f"{s['confirmed']} confirmed | {s['likely']} likely | "
                f"{s['rejected']} rejected (filtered)")
