"""
core/orchestrator.py — Tool Orchestration Engine v3.0 OMNI
===========================================================
Coordinates established security tools (nuclei, subfinder, dalfox, etc.)
with automatic fallbacks and Maestro-aware resource management.

When a tool is unavailable or times out, logs the gap and continues.
Never stops the pipeline — always returns partial results.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import shutil
import shlex
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Dict, Any, Optional, Tuple

log = logging.getLogger("nexus.orchestrator")

# ── Tool availability cache ───────────────────────────────────────────────────

_TOOL_CACHE: Dict[str, bool] = {}

def tool_available(name: str) -> bool:
    if name not in _TOOL_CACHE:
        _TOOL_CACHE[name] = shutil.which(name) is not None
    return _TOOL_CACHE[name]

def audit_tools() -> Dict[str, bool]:
    """Check which tools are installed."""
    tools = [
        "subfinder", "amass", "assetfinder", "findomain",
        "nuclei", "httpx", "naabu",
        "dalfox", "katana", "gau", "waybackurls",
        "ffuf", "feroxbuster", "gobuster",
        "dnsx", "massdns",
        "subzy", "subjack",
        "jsleak", "trufflehog",
        "whatweb", "wappalyzer",
        "sqlmap",
        "nmap",
        "curl", "wget",
    ]
    results = {t: tool_available(t) for t in tools}
    installed = [t for t, ok in results.items() if ok]
    missing   = [t for t, ok in results.items() if not ok]
    log.info("[TOOLS] Installed (%d): %s", len(installed), ", ".join(installed))
    if missing:
        log.warning("[TOOLS] Missing (%d): %s", len(missing), ", ".join(missing[:15]))
    return results


@dataclass
class ToolResult:
    tool: str
    success: bool
    output: str = ""
    findings: List[Dict] = field(default_factory=list)
    error: str = ""
    duration_sec: float = 0.0


class ToolOrchestrator:
    """
    Runs security tools as subprocesses, parses their output,
    and returns structured findings. Maestro-aware: respects
    SystemState.WORKERS and SystemState.SCAN_DELAY.
    """

    def __init__(self, workspace: Path, timeout_multiplier: float = 1.0):
        self.workspace = workspace
        self.workspace.mkdir(parents=True, exist_ok=True)
        self.timeout_mult = timeout_multiplier
        self._results: List[ToolResult] = []

    # ── Runner ────────────────────────────────────────────────────────────────

    async def run_tool(self, cmd: List[str], label: str,
                       timeout: int = 120) -> ToolResult:
        """Run a tool subprocess safely and return structured result."""
        from core.maestro import SystemState

        tool = cmd[0]
        if not tool_available(tool):
            log.debug("[TOOLS] %s not installed — skipping", tool)
            return ToolResult(tool=tool, success=False, error="not_installed")

        # Respect Maestro resource limits
        effective_timeout = int(timeout * self.timeout_mult)
        if SystemState.MODE == "CRITICAL":
            effective_timeout = min(effective_timeout, 30)
        elif SystemState.MODE == "THROTTLED":
            effective_timeout = min(effective_timeout, 60)

        log.info("[TOOLS] Running: %s [timeout=%ds]", label, effective_timeout)
        t0 = time.time()

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=str(self.workspace),
            )
            try:
                stdout, stderr = await asyncio.wait_for(
                    proc.communicate(), timeout=effective_timeout
                )
            except asyncio.TimeoutError:
                proc.kill()
                await proc.communicate()
                log.warning("[TOOLS] %s timed out after %ds", tool, effective_timeout)
                return ToolResult(tool=tool, success=False, error="timeout",
                                  duration_sec=time.time() - t0)

            duration = round(time.time() - t0, 1)
            output = stdout.decode(errors="replace").strip()
            err    = stderr.decode(errors="replace").strip()

            log.info("[TOOLS] %s done in %.1fs | %d lines output",
                     label, duration, output.count("\n") + 1)

            result = ToolResult(tool=tool, success=True, output=output,
                                duration_sec=duration, error=err[:200] if err else "")
            self._results.append(result)
            return result

        except FileNotFoundError:
            _TOOL_CACHE[tool] = False
            return ToolResult(tool=tool, success=False, error="not_found")
        except Exception as e:
            log.error("[TOOLS] %s error: %s", tool, e)
            return ToolResult(tool=tool, success=False, error=str(e)[:100])

    # ── Subdomain Enumeration ─────────────────────────────────────────────────

    async def enumerate_subdomains(self, domain: str,
                                   mode: str = "standard") -> List[str]:
        """
        Try multiple subdomain tools in parallel, merge results.
        Falls back gracefully if tools are missing.
        """
        subdomains: set = set()
        tasks = []

        if tool_available("subfinder"):
            tasks.append(self._subfinder(domain, mode))
        if tool_available("amass") and mode == "deep":
            tasks.append(self._amass(domain))
        if tool_available("assetfinder"):
            tasks.append(self._assetfinder(domain))
        if tool_available("findomain"):
            tasks.append(self._findomain(domain))

        if not tasks:
            log.warning("[RECON] No subdomain tools installed — using DNS-only fallback")
            return await self._dns_fallback(domain)

        results = await asyncio.gather(*tasks, return_exceptions=True)
        for r in results:
            if isinstance(r, list):
                subdomains.update(r)

        found = sorted(subdomains)
        log.info("[RECON] Subdomains found: %d for %s", len(found), domain)
        return found

    async def _subfinder(self, domain: str, mode: str) -> List[str]:
        depth = ["-all"] if mode == "deep" else []
        r = await self.run_tool(
            ["subfinder", "-d", domain, "-silent", "-o", "/dev/stdout"] + depth,
            f"subfinder:{domain}", timeout=120
        )
        return [l.strip() for l in r.output.splitlines() if l.strip()] if r.success else []

    async def _amass(self, domain: str) -> List[str]:
        r = await self.run_tool(
            ["amass", "enum", "-passive", "-d", domain, "-o", "/dev/stdout"],
            f"amass:{domain}", timeout=180
        )
        return [l.strip() for l in r.output.splitlines() if l.strip()] if r.success else []

    async def _assetfinder(self, domain: str) -> List[str]:
        r = await self.run_tool(
            ["assetfinder", "--subs-only", domain],
            f"assetfinder:{domain}", timeout=60
        )
        return [l.strip() for l in r.output.splitlines()
                if l.strip() and domain in l] if r.success else []

    async def _findomain(self, domain: str) -> List[str]:
        r = await self.run_tool(
            ["findomain", "-t", domain, "-q"],
            f"findomain:{domain}", timeout=60
        )
        return [l.strip() for l in r.output.splitlines() if l.strip()] if r.success else []

    async def _dns_fallback(self, domain: str) -> List[str]:
        """Basic DNS resolution fallback using Python socket."""
        import socket
        common = ["www", "api", "dev", "staging", "test", "admin", "portal",
                  "app", "mail", "auth", "login", "secure", "beta", "v2",
                  "shop", "blog", "docs", "support", "dashboard", "mobile"]
        found = []
        for sub in common:
            hostname = f"{sub}.{domain}"
            try:
                socket.gethostbyname(hostname)
                found.append(hostname)
            except socket.gaierror:
                pass
        return found

    # ── URL Discovery ─────────────────────────────────────────────────────────

    async def discover_urls(self, target: str, mode: str = "standard") -> List[str]:
        """Collect URLs from multiple sources."""
        urls: set = set()
        tasks = []

        if tool_available("gau"):
            tasks.append(self._gau(target))
        if tool_available("waybackurls"):
            tasks.append(self._waybackurls(target))
        if tool_available("katana") and mode in ("standard", "deep"):
            tasks.append(self._katana(target, mode))

        if tasks:
            results = await asyncio.gather(*tasks, return_exceptions=True)
            for r in results:
                if isinstance(r, list):
                    urls.update(r)

        found = sorted(urls)
        log.info("[RECON] URLs discovered: %d from %s", len(found), target)
        return found

    async def _gau(self, target: str) -> List[str]:
        domain = target.replace("https://", "").replace("http://", "").split("/")[0]
        r = await self.run_tool(["gau", "--subs", domain], f"gau:{domain}", timeout=90)
        return [l.strip() for l in r.output.splitlines() if l.strip().startswith("http")] if r.success else []

    async def _waybackurls(self, target: str) -> List[str]:
        domain = target.replace("https://", "").replace("http://", "").split("/")[0]
        r = await self.run_tool(["waybackurls", domain], f"waybackurls:{domain}", timeout=60)
        return [l.strip() for l in r.output.splitlines() if l.strip().startswith("http")] if r.success else []

    async def _katana(self, target: str, mode: str) -> List[str]:
        depth = "3" if mode == "deep" else "2"
        r = await self.run_tool(
            ["katana", "-u", target, "-d", depth, "-silent", "-o", "/dev/stdout"],
            f"katana:{target[:40]}", timeout=120
        )
        return [l.strip() for l in r.output.splitlines() if l.strip().startswith("http")] if r.success else []

    # ── HTTP Probing ──────────────────────────────────────────────────────────

    async def probe_http(self, hosts: List[str]) -> List[Dict]:
        """Probe list of hosts with httpx to find live ones."""
        if not hosts:
            return []

        if not tool_available("httpx"):
            log.warning("[TOOLS] httpx not installed — skipping HTTP probe")
            return [{"url": h, "status": 0} for h in hosts[:50]]

        # Write hosts to temp file
        tmp = self.workspace / "hosts_probe.txt"
        tmp.write_text("\n".join(hosts), encoding="utf-8")

        r = await self.run_tool(
            ["httpx", "-l", str(tmp), "-silent", "-json",
             "-title", "-status-code", "-tech-detect", "-follow-redirects"],
            "httpx:probe", timeout=180
        )

        results = []
        if r.success:
            for line in r.output.splitlines():
                try:
                    results.append(json.loads(line))
                except json.JSONDecodeError:
                    pass

        tmp.unlink(missing_ok=True)
        log.info("[TOOLS] httpx found %d live hosts from %d", len(results), len(hosts))
        return results

    # ── Nuclei Scanner ────────────────────────────────────────────────────────

    async def run_nuclei(self, target: str, mode: str = "standard",
                         templates: Optional[List[str]] = None) -> List[Dict]:
        """
        Run nuclei against target. Returns structured findings.
        Respects Maestro concurrency limits.
        """
        if not tool_available("nuclei"):
            log.warning("[TOOLS] nuclei not installed — skipping template scan")
            return []

        from core.maestro import SystemState

        # Build nuclei command
        outfile = self.workspace / f"nuclei_{int(time.time())}.json"
        rate = str(min(150, SystemState.CONCURRENCY * 3))

        cmd = [
            "nuclei",
            "-u", target,
            "-json-export", str(outfile),
            "-silent",
            "-rate-limit", rate,
            "-bulk-size", str(SystemState.WORKERS * 2),
            "-timeout", "10",
            "-retries", "1",
        ]

        if mode == "quick":
            cmd += ["-severity", "critical,high", "-tags", "cve,exposed"]
        elif mode == "deep":
            cmd += ["-severity", "critical,high,medium"]
        else:
            cmd += ["-severity", "critical,high,medium", "-tags", "cve,misconfig,exposed,takeover"]

        if templates:
            for t in templates:
                cmd += ["-t", t]

        timeout = {"quick": 120, "standard": 300, "deep": 600}.get(mode, 300)
        r = await self.run_tool(cmd, f"nuclei:{target[:40]}", timeout=timeout)

        findings = []
        if outfile.exists():
            try:
                for line in outfile.read_text(encoding="utf-8").splitlines():
                    if line.strip():
                        try:
                            findings.append(json.loads(line))
                        except json.JSONDecodeError:
                            pass
            except Exception as e:
                log.error("[TOOLS] nuclei output parse error: %s", e)
            outfile.unlink(missing_ok=True)

        log.info("[TOOLS] nuclei: %d findings from %s", len(findings), target)
        return findings

    # ── Subdomain Takeover ────────────────────────────────────────────────────

    async def check_takeover(self, subdomains: List[str]) -> List[Dict]:
        """Check for subdomain takeover using subzy or subjack."""
        if not subdomains:
            return []

        findings = []

        if tool_available("subzy"):
            tmp = self.workspace / "subs_takeover.txt"
            tmp.write_text("\n".join(subdomains), encoding="utf-8")
            r = await self.run_tool(
                ["subzy", "run", "--targets", str(tmp), "--hide_fails"],
                "subzy", timeout=120
            )
            if r.success:
                for line in r.output.splitlines():
                    if "VULNERABLE" in line.upper():
                        findings.append({
                            "type": "subdomain_takeover",
                            "url": line.strip(),
                            "severity": "high",
                            "tool": "subzy",
                            "confirmed": True,
                        })
            tmp.unlink(missing_ok=True)

        return findings

    # ── JS Secret Scanning ────────────────────────────────────────────────────

    async def scan_js_secrets(self, urls: List[str]) -> List[Dict]:
        """Scan JavaScript files for exposed secrets/keys."""
        if not tool_available("trufflehog") and not tool_available("jsleak"):
            log.warning("[TOOLS] No JS secret scanner installed (trufflehog/jsleak)")
            return []

        findings = []
        js_urls = [u for u in urls if u.endswith(".js")][:50]

        if not js_urls:
            return []

        if tool_available("jsleak"):
            tmp = self.workspace / "js_urls.txt"
            tmp.write_text("\n".join(js_urls), encoding="utf-8")
            r = await self.run_tool(
                ["jsleak", "-l", str(tmp), "-s"],
                "jsleak", timeout=120
            )
            if r.success:
                for line in r.output.splitlines():
                    if line.strip() and ("secret" in line.lower() or "key" in line.lower()
                                         or "token" in line.lower() or "password" in line.lower()):
                        findings.append({
                            "type": "secret_exposure",
                            "url": "js_file",
                            "evidence": line.strip()[:200],
                            "severity": "high",
                            "tool": "jsleak",
                            "confirmed": False,
                        })
            tmp.unlink(missing_ok=True)

        return findings

    # ── Port Scan ─────────────────────────────────────────────────────────────

    async def port_scan(self, host: str, mode: str = "standard") -> List[int]:
        """Quick port scan using naabu."""
        if not tool_available("naabu"):
            log.debug("[TOOLS] naabu not installed — skipping port scan")
            return [80, 443]  # Assume defaults

        ports = "80,443,8080,8443,8000,8888,3000,5000" if mode != "deep" else "top-1000"
        r = await self.run_tool(
            ["naabu", "-host", host, "-p", ports, "-silent"],
            f"naabu:{host}", timeout=60
        )
        found = []
        if r.success:
            for line in r.output.splitlines():
                if ":" in line:
                    try:
                        found.append(int(line.split(":")[-1].strip()))
                    except ValueError:
                        pass
        return found or [80, 443]

    # ── Summary ───────────────────────────────────────────────────────────────

    def summary(self) -> Dict:
        total = len(self._results)
        ok    = sum(1 for r in self._results if r.success)
        skipped = sum(1 for r in self._results if r.error == "not_installed")
        return {
            "tools_run": total,
            "successful": ok,
            "skipped_not_installed": skipped,
            "failed": total - ok - skipped,
            "results": [
                {"tool": r.tool, "success": r.success,
                 "findings": len(r.findings), "duration": r.duration_sec}
                for r in self._results
            ]
        }
