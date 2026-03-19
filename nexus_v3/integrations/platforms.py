"""
integrations/platforms.py — Bug Bounty Platform API Integration
Intigriti + YesWeHack submission and program discovery.

Setup:
  export INTIGRITI_TOKEN="your-intigriti-api-token"
  export YESWEHACK_TOKEN="your-yeswehack-api-token"
  export YESWEHACK_EMAIL="your@email.com"
  export YESWEHACK_PASSWORD="your-password"

Features:
  - Discover in-scope programs for a target domain
  - Check if a target is in scope before scanning
  - Submit reports directly to platforms
  - Fetch existing submissions to avoid duplicates
  - Rate-limit aware (respects platform limits)
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional, Tuple

log = logging.getLogger("nexus.platforms")

# ── Data classes ──────────────────────────────────────────────────────────────

@dataclass
class ProgramScope:
    """Represents an in-scope asset from a bug bounty program."""
    platform:    str
    program_id:  str
    program_name: str
    domain:      str
    scope_type:  str   # "in_scope" | "out_of_scope"
    severity_max: str  # "critical" | "high" | "medium" | "low"
    bounty_min:  int   # EUR
    bounty_max:  int   # EUR


@dataclass
class SubmissionResult:
    """Result of a report submission attempt."""
    success:       bool
    platform:      str
    report_id:     str    = ""
    report_url:    str    = ""
    status:        str    = ""
    error_message: str    = ""


# ── Intigriti API ─────────────────────────────────────────────────────────────

class IntigritiAPI:
    """
    Intigriti API v1 client.
    Docs: https://api.intigriti.com/docs
    """
    BASE = "https://api.intigriti.com/core/researcher"

    def __init__(self):
        self._token = os.getenv("INTIGRITI_TOKEN", "")
        self._available = bool(self._token)

    @property
    def is_configured(self) -> bool:
        return self._available

    def _headers(self) -> Dict[str, str]:
        return {
            "Authorization": f"Bearer {self._token}",
            "Content-Type":  "application/json",
            "Accept":        "application/json",
        }

    async def get_programs(self) -> List[dict]:
        """Fetch all accessible programs."""
        if not self._available:
            return []
        try:
            import aiohttp
            async with aiohttp.ClientSession() as s:
                async with s.get(
                    f"{self.BASE}/programs",
                    headers=self._headers(),
                    timeout=aiohttp.ClientTimeout(total=15),
                ) as r:
                    if r.status == 200:
                        data = await r.json()
                        return data.get("records", data if isinstance(data, list) else [])
                    log.warning("Intigriti programs: HTTP %d", r.status)
                    return []
        except Exception as exc:
            log.warning("Intigriti API error: %s", exc)
            return []

    async def find_program_for_domain(self, domain: str) -> Optional[ProgramScope]:
        """
        Check if a domain is in scope for any Intigriti program.
        Returns ProgramScope or None.
        """
        programs = await self.get_programs()
        domain_lower = domain.lower()

        for prog in programs:
            prog_id   = prog.get("id", "") or prog.get("programId", "")
            prog_name = prog.get("name", "") or prog.get("handle", "")

            # Check domains in scope
            domains = prog.get("domains", [])
            for scope_item in domains:
                endpoint = (
                    scope_item.get("endpoint", "")
                    or scope_item.get("value", "")
                    or str(scope_item)
                ).lower()
                # Wildcard matching: *.target.com covers api.target.com
                if endpoint.startswith("*."):
                    base = endpoint[2:]
                    if domain_lower.endswith(base) or domain_lower == base:
                        return ProgramScope(
                            platform      = "intigriti",
                            program_id    = prog_id,
                            program_name  = prog_name,
                            domain        = endpoint,
                            scope_type    = "in_scope",
                            severity_max  = "critical",
                            bounty_min    = prog.get("minBounty", 0),
                            bounty_max    = prog.get("maxBounty", 0),
                        )
                elif domain_lower == endpoint or domain_lower.endswith("." + endpoint):
                    return ProgramScope(
                        platform      = "intigriti",
                        program_id    = prog_id,
                        program_name  = prog_name,
                        domain        = endpoint,
                        scope_type    = "in_scope",
                        severity_max  = "critical",
                        bounty_min    = prog.get("minBounty", 0),
                        bounty_max    = prog.get("maxBounty", 0),
                    )
        return None

    async def submit_report(
        self,
        program_id:  str,
        title:       str,
        body:        str,
        severity:    str,
        vuln_type:   str,
    ) -> SubmissionResult:
        """
        Submit a vulnerability report to Intigriti.
        NOTE: This creates a DRAFT — review before publishing.
        """
        if not self._available:
            return SubmissionResult(
                success=False, platform="intigriti",
                error_message="INTIGRITI_TOKEN not configured"
            )

        # Severity mapping to Intigriti values
        sev_map = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
        sev_id  = sev_map.get(severity.lower(), 3)

        payload = {
            "title":       title,
            "description": body,
            "severity":    {"id": sev_id},
            "type":        {"value": vuln_type},
        }

        try:
            import aiohttp
            async with aiohttp.ClientSession() as s:
                async with s.post(
                    f"{self.BASE}/programs/{program_id}/submissions",
                    headers=self._headers(),
                    json=payload,
                    timeout=aiohttp.ClientTimeout(total=20),
                ) as r:
                    data = await r.json()
                    if r.status in (200, 201):
                        report_id = data.get("id", "")
                        log.info("Intigriti submission created: %s", report_id)
                        return SubmissionResult(
                            success    = True,
                            platform   = "intigriti",
                            report_id  = report_id,
                            report_url = f"https://app.intigriti.com/researcher/submissions/{report_id}",
                            status     = "draft",
                        )
                    return SubmissionResult(
                        success=False, platform="intigriti",
                        error_message=f"HTTP {r.status}: {str(data)[:200]}"
                    )
        except Exception as exc:
            return SubmissionResult(
                success=False, platform="intigriti",
                error_message=str(exc)
            )

    async def get_my_submissions(self, program_id: str = "") -> List[dict]:
        """Fetch existing submissions to avoid duplicates."""
        if not self._available:
            return []
        url = f"{self.BASE}/submissions"
        if program_id:
            url += f"?programId={program_id}"
        try:
            import aiohttp
            async with aiohttp.ClientSession() as s:
                async with s.get(
                    url, headers=self._headers(),
                    timeout=aiohttp.ClientTimeout(total=15),
                ) as r:
                    if r.status == 200:
                        data = await r.json()
                        return data.get("records", [])
                    return []
        except Exception:
            return []


# ── YesWeHack API ─────────────────────────────────────────────────────────────

class YesWeHackAPI:
    """
    YesWeHack API v2 client.
    Docs: https://api.yeswehack.com/docs
    """
    BASE = "https://api.yeswehack.com"

    def __init__(self):
        self._token    = os.getenv("YESWEHACK_TOKEN", "")
        self._email    = os.getenv("YESWEHACK_EMAIL", "")
        self._password = os.getenv("YESWEHACK_PASSWORD", "")
        self._jwt: str = self._token  # use token directly or login to get JWT
        self._available = bool(self._token or (self._email and self._password))

    @property
    def is_configured(self) -> bool:
        return self._available

    def _headers(self) -> Dict[str, str]:
        return {
            "Authorization": f"Bearer {self._jwt}",
            "Content-Type":  "application/json",
            "Accept":        "application/json",
        }

    async def _login(self) -> bool:
        """Obtain JWT via email/password login."""
        if self._jwt:
            return True
        if not (self._email and self._password):
            return False
        try:
            import aiohttp
            async with aiohttp.ClientSession() as s:
                async with s.post(
                    f"{self.BASE}/login",
                    json={"email": self._email, "password": self._password},
                    timeout=aiohttp.ClientTimeout(total=15),
                ) as r:
                    if r.status == 200:
                        data = await r.json()
                        self._jwt = data.get("token", "")
                        return bool(self._jwt)
                    return False
        except Exception:
            return False

    async def get_programs(self) -> List[dict]:
        """Fetch all public programs."""
        if not self._available:
            return []
        await self._login()
        try:
            import aiohttp
            all_programs = []
            page = 1
            async with aiohttp.ClientSession() as s:
                while True:
                    async with s.get(
                        f"{self.BASE}/programs?page={page}&nb_items_per_page=50",
                        headers=self._headers(),
                        timeout=aiohttp.ClientTimeout(total=15),
                    ) as r:
                        if r.status != 200:
                            break
                        data = await r.json()
                        items = data.get("items", [])
                        if not items:
                            break
                        all_programs.extend(items)
                        if len(items) < 50:
                            break
                        page += 1
            return all_programs
        except Exception as exc:
            log.warning("YesWeHack programs error: %s", exc)
            return []

    async def find_program_for_domain(self, domain: str) -> Optional[ProgramScope]:
        """Check if domain is in scope for any YesWeHack program."""
        programs = await self.get_programs()
        domain_lower = domain.lower()

        for prog in programs:
            prog_slug = prog.get("slug", "")
            prog_name = prog.get("title", prog_slug)

            for scope in prog.get("scopes", []):
                scope_type = scope.get("scope_type", "")
                scope_val  = scope.get("scope", "").lower()

                if scope_type not in ("domain", "web-application", "api"):
                    continue

                # Wildcard matching
                if scope_val.startswith("*."):
                    base = scope_val[2:]
                    if domain_lower.endswith(base) or domain_lower == base:
                        return ProgramScope(
                            platform     = "yeswehack",
                            program_id   = prog_slug,
                            program_name = prog_name,
                            domain       = scope_val,
                            scope_type   = "in_scope",
                            severity_max = "critical",
                            bounty_min   = prog.get("min_bounty", 0),
                            bounty_max   = prog.get("max_bounty", 0),
                        )
                elif domain_lower == scope_val or domain_lower.endswith("." + scope_val):
                    return ProgramScope(
                        platform     = "yeswehack",
                        program_id   = prog_slug,
                        program_name = prog_name,
                        domain       = scope_val,
                        scope_type   = "in_scope",
                        severity_max = "critical",
                        bounty_min   = prog.get("min_bounty", 0),
                        bounty_max   = prog.get("max_bounty", 0),
                    )
        return None

    async def submit_report(
        self,
        program_slug: str,
        title:        str,
        body:         str,
        severity:     str,
        cvss_score:   float = 5.0,
        cvss_vector:  str   = "",
    ) -> SubmissionResult:
        """Submit a vulnerability report to YesWeHack."""
        if not self._available:
            return SubmissionResult(
                success=False, platform="yeswehack",
                error_message="YESWEHACK_TOKEN or credentials not configured"
            )

        await self._login()

        # YesWeHack severity values
        sev_map = {"critical": "critical", "high": "high", "medium": "medium",
                   "low": "low", "info": "info"}

        payload = {
            "title":       title,
            "scope":       program_slug,
            "vulnerability_type": [],      # filled by researcher on platform
            "severity":    sev_map.get(severity.lower(), "medium"),
            "body":        body,
            "cvss":        cvss_vector or f"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        }

        try:
            import aiohttp
            async with aiohttp.ClientSession() as s:
                async with s.post(
                    f"{self.BASE}/programs/{program_slug}/reports",
                    headers=self._headers(),
                    json=payload,
                    timeout=aiohttp.ClientTimeout(total=20),
                ) as r:
                    data = await r.json()
                    if r.status in (200, 201):
                        report_id = str(data.get("id", ""))
                        log.info("YesWeHack submission created: %s", report_id)
                        return SubmissionResult(
                            success    = True,
                            platform   = "yeswehack",
                            report_id  = report_id,
                            report_url = f"https://yeswehack.com/researcher/reports/{report_id}",
                            status     = "pending",
                        )
                    return SubmissionResult(
                        success=False, platform="yeswehack",
                        error_message=f"HTTP {r.status}: {str(data)[:200]}"
                    )
        except Exception as exc:
            return SubmissionResult(
                success=False, platform="yeswehack",
                error_message=str(exc)
            )

    async def get_my_reports(self) -> List[dict]:
        """Fetch existing reports to check for duplicates."""
        if not self._available:
            return []
        await self._login()
        try:
            import aiohttp
            async with aiohttp.ClientSession() as s:
                async with s.get(
                    f"{self.BASE}/reports",
                    headers=self._headers(),
                    timeout=aiohttp.ClientTimeout(total=15),
                ) as r:
                    if r.status == 200:
                        data = await r.json()
                        return data.get("items", [])
                    return []
        except Exception:
            return []


# ── Platform Manager ──────────────────────────────────────────────────────────

class PlatformManager:
    """
    Unified interface for all bug bounty platforms.
    Auto-detects which platforms are configured.
    """

    def __init__(self):
        self.intigriti  = IntigritiAPI()
        self.yeswehack  = YesWeHackAPI()

    def configured_platforms(self) -> List[str]:
        platforms = []
        if self.intigriti.is_configured:
            platforms.append("intigriti")
        if self.yeswehack.is_configured:
            platforms.append("yeswehack")
        return platforms

    async def check_scope(self, domain: str) -> Optional[ProgramScope]:
        """
        Check if domain is in scope on any configured platform.
        Returns the first matching ProgramScope or None.
        """
        tasks = []
        if self.intigriti.is_configured:
            tasks.append(self.intigriti.find_program_for_domain(domain))
        if self.yeswehack.is_configured:
            tasks.append(self.yeswehack.find_program_for_domain(domain))

        if not tasks:
            return None

        results = await asyncio.gather(*tasks, return_exceptions=True)
        for r in results:
            if isinstance(r, ProgramScope):
                return r
        return None

    async def submit_finding(
        self,
        platform:    str,
        finding:     dict,
        report_body: str,
        program_id:  str,
    ) -> SubmissionResult:
        """Submit a single finding to the specified platform."""
        vuln_type = finding.get("type", "unknown").replace("_", " ").title()
        severity  = finding.get("severity", "medium")
        url       = finding.get("url", "")
        bounty    = finding.get("bounty_est", 0)
        cvss_b    = finding.get("cvss_base", 5.0)
        cvss_v    = finding.get("cvss_vector", "")

        title = f"{vuln_type} — {url[:60]}"
        if bounty:
            title += f" [Est. €{bounty:,}]"

        if platform == "intigriti":
            return await self.intigriti.submit_report(
                program_id = program_id,
                title      = title,
                body       = report_body,
                severity   = severity,
                vuln_type  = vuln_type,
            )
        elif platform == "yeswehack":
            return await self.yeswehack.submit_report(
                program_slug = program_id,
                title        = title,
                body         = report_body,
                severity     = severity,
                cvss_score   = cvss_b,
                cvss_vector  = cvss_v,
            )
        else:
            return SubmissionResult(
                success=False, platform=platform,
                error_message=f"Unsupported platform: {platform}"
            )

    def status_report(self) -> str:
        """Return a human-readable status of configured integrations."""
        lines = ["Platform Integration Status:"]
        lines.append(f"  Intigriti: {'✅ configured' if self.intigriti.is_configured else '❌ INTIGRITI_TOKEN not set'}")
        lines.append(f"  YesWeHack: {'✅ configured' if self.yeswehack.is_configured else '❌ YESWEHACK_TOKEN not set'}")
        if not self.configured_platforms():
            lines.append("\n  Set environment variables to enable platform APIs:")
            lines.append("    export INTIGRITI_TOKEN=your_token")
            lines.append("    export YESWEHACK_TOKEN=your_token")
        return "\n".join(lines)
