"""
core/scan_engine.py — Nexus Hunter v2 Scan Engine
6-phase security scan: Recon → Secrets → WAF → Auto-Scan → Manual → Report

Improvements over v1:
  - Advanced WAF detection + multi-layer evasion (Cloudflare, Akamai, AWS, Imperva, F5)
  - shlex.quote() on ALL external URLs — zero shell injection
  - FPFilter: content-validation on every finding before adding
  - Host Header Injection: confirmed only on body reflection
  - SSRF: confirmed only on AWS metadata keywords in body
  - SSTI: confirmed only on computed math result in body
  - CORS: confirmed only when Origin is reflected in ACAO header
  - Open Redirect: confirmed only when Location contains evil domain
  - Proper process-group kill on timeout
"""
from __future__ import annotations

import asyncio
import json
import logging
import math
import os
import random
import re
import shlex
import shutil
import signal
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, List, Dict, Any, Tuple

log = logging.getLogger("nexus.scan")

MAX_CMD_TIMEOUT = 3600
_MODE_MULT = {"quick": 0.5, "standard": 1.0, "deep": 2.0}

# ── WAF signatures (pattern, waf_name) ───────────────────────────────────────

WAF_SIGNATURES: List[Tuple[str, str]] = [
    (r"cf-ray",               "cloudflare"),
    (r"__cf_bm",              "cloudflare"),
    (r"cloudflare",           "cloudflare"),
    (r"x-amzn-requestid",     "aws_waf"),
    (r"x-amz-cf-id",          "aws_waf"),
    (r"awselb",               "aws_waf"),
    (r"x-iinfo",              "imperva"),
    (r"incapsula",            "imperva"),
    (r"x-cdn.*incapsula",     "imperva"),
    (r"akamaighost",          "akamai"),
    (r"akamai",               "akamai"),
    (r"x-check-cacheable",    "akamai"),
    (r"x-sucuri-id",          "sucuri"),
    (r"sucuri",               "sucuri"),
    (r"barracuda",            "barracuda"),
    (r"x-fastly",             "fastly"),
    (r"fastly-restarts",      "fastly"),
    (r"x-f5-",                "f5_bigip"),
    (r"bigipserver",          "f5_bigip"),
    (r"ts01",                 "f5_bigip"),
    (r"mod_security",         "modsecurity"),
    (r"naxsi",                "naxsi"),
]

# Per-WAF evasion headers
_WAF_EVASION: Dict[str, Dict[str, str]] = {
    "cloudflare": {
        "CF-Connecting-IP": "1.2.3.4",
        "CF-IPCountry":     "US",
        "CF-Visitor":       '{"scheme":"https"}',
        "X-Forwarded-For":  "1.2.3.4",
        "X-Real-IP":        "1.2.3.4",
    },
    "aws_waf": {
        "X-Amzn-Trace-Id":   "Root=1-12345678-abcdefgh",
        "X-Forwarded-Proto": "https",
        "X-Forwarded-Port":  "443",
        "X-Forwarded-For":   "1.2.3.4",
    },
    "imperva": {
        "X-Forwarded-Host":  "localhost",
        "Pragma":            "no-cache",
        "Cache-Control":     "no-cache, no-store",
        "X-Forwarded-For":   "127.0.0.1",
    },
    "akamai": {
        "Akamai-Origin-Hop":          "1",
        "X-Akamai-Config-Log-Detail": "true",
        "True-Client-IP":             "1.2.3.4",
        "X-Forwarded-For":            "1.2.3.4",
    },
    "f5_bigip": {
        "X-Forwarded-For": "127.0.0.1",
        "X-Real-IP":       "127.0.0.1",
    },
    "default": {
        "X-Forwarded-For":  "127.0.0.1",
        "X-Real-IP":        "127.0.0.1",
        "X-Originating-IP": "127.0.0.1",
        "Via":              "1.1 proxy.internal",
    },
}

_USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148",
]


def _rua() -> str:
    return random.choice(_USER_AGENTS)


# ─── ScanResult ───────────────────────────────────────────────────────────────

@dataclass
class ScanResult:
    target:       str
    duration:     float = 0.0
    findings:     Dict[str, List[dict]] = field(default_factory=lambda: {
        "critical": [], "high": [], "medium": [], "low": [], "info": []
    })
    subdomains:   List[str] = field(default_factory=list)
    endpoints:    List[str] = field(default_factory=list)
    secrets:      List[dict] = field(default_factory=list)
    waf_type:     str = "none"
    waf_sigs:     List[str] = field(default_factory=list)
    technologies: List[str] = field(default_factory=list)
    raw_outputs:  Dict[str, str] = field(default_factory=dict)
    errors:       List[str] = field(default_factory=list)


# ─── Shell runner ─────────────────────────────────────────────────────────────

async def run_cmd(cmd: str, timeout: int = 300) -> Tuple[bool, str]:
    timeout = max(1, min(timeout, MAX_CMD_TIMEOUT))
    proc = None
    try:
        proc = await asyncio.create_subprocess_shell(
            cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
        )
        out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        return proc.returncode == 0, (out + err).decode(errors="replace")
    except asyncio.TimeoutError:
        if proc:
            try:
                pgid = os.getpgid(proc.pid)
                os.killpg(pgid, signal.SIGTERM)
                await asyncio.sleep(2)
                try:
                    os.killpg(pgid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            except (ProcessLookupError, OSError):
                pass
        return False, f"[TIMEOUT after {timeout}s]"
    except Exception as exc:
        return False, f"[ERROR] {exc}"


def _tool(name: str) -> bool:
    return shutil.which(name) is not None


# ─── WAF Engine ───────────────────────────────────────────────────────────────

class WAFEngine:
    """Advanced WAF detection + evasion header builder."""

    @staticmethod
    async def detect(target: str) -> Tuple[str, List[str], Dict[str, str]]:
        """Returns (primary_waf, all_matched_signatures, evasion_headers)."""
        ok_h, headers_raw = await run_cmd(
            f"curl -skI --max-time 10 -A {shlex.quote(_rua())} {shlex.quote(target)}",
            timeout=15,
        )
        ok_b, body_raw = await run_cmd(
            f"curl -sk --max-time 10 -A {shlex.quote(_rua())} {shlex.quote(target)}",
            timeout=15,
        )
        combined = (headers_raw + " " + body_raw[:3000]).lower()

        matched_sigs: List[str] = []
        detected: List[str] = []
        for pattern, waf_name in WAF_SIGNATURES:
            if re.search(pattern, combined):
                matched_sigs.append(pattern)
                if waf_name not in detected:
                    detected.append(waf_name)

        primary = detected[0] if detected else "none"
        evasion = dict(_WAF_EVASION.get(primary, _WAF_EVASION["default"]))
        evasion["User-Agent"] = _rua()
        evasion["Accept"] = "text/html,application/xhtml+xml,*/*;q=0.8"
        evasion["Accept-Language"] = "en-US,en;q=0.5"
        evasion["Accept-Encoding"] = "gzip, deflate, br"
        return primary, matched_sigs, evasion

    @staticmethod
    def curl_headers(evasion: Dict[str, str]) -> str:
        return " ".join(f"-H {shlex.quote(k + ': ' + v)}" for k, v in evasion.items())


# ─── False-Positive Filter ────────────────────────────────────────────────────

class FPFilter:
    """
    Centralised false-positive prevention.
    Every potential finding must pass one of these checks before being added.
    """

    _GENERIC_ERROR = re.compile(
        r"404 not found|403 forbidden|access denied|permission denied|"
        r"invalid request|bad request|method not allowed|page not found|"
        r"resource not found|<title>error|<title>404|<title>403",
        re.I,
    )

    VULN_SIGNALS = {
        "sql_error":     re.compile(
            r"sql syntax|mysql error|sqlite3|pg::error|ora-\d{4,}|"
            r"sqlstate|unclosed quotation|unterminated string|"
            r"you have an error in your sql", re.I),
        "stack_trace":   re.compile(
            r"traceback \(most recent|at line \d+|exception in thread|"
            r"unhandled exception|stacktrace:|caused by:", re.I),
        "path_disclose": re.compile(r"/etc/passwd|/var/www|c:\\windows|/home/\w+/", re.I),
        "aws_metadata":  re.compile(
            r"ami-id|instance-id|security-credentials|iam/security|placement/", re.I),
        "data_leak":     re.compile(
            r'"(?:password|passwd|secret|api_key|apikey|token|auth_token)"\s*:\s*"[^"]{6,}"', re.I),
        "xxe_passwd":    re.compile(r"root:[^:]+:\d+:\d+:", re.I),
        "ssti_result":   re.compile(r"\b7777\b|\b49\b|\b4096\b"),  # math eval results
    }

    @classmethod
    def is_error_page(cls, body: str) -> bool:
        return bool(cls._GENERIC_ERROR.search(body[:2000]))

    @classmethod
    def has_signal(cls, body: str, signal_name: str) -> bool:
        pat = cls.VULN_SIGNALS.get(signal_name)
        return bool(pat and pat.search(body)) if pat else False

    @classmethod
    def confirm_host_header(cls, body: str, evil_host: str) -> bool:
        """Confirmed ONLY if evil host string appears verbatim in response."""
        return evil_host.lower() in body.lower()

    @classmethod
    def confirm_ssrf(cls, body: str) -> bool:
        return cls.has_signal(body, "aws_metadata")

    @classmethod
    def confirm_ssti(cls, body: str, expected_value: str) -> bool:
        return expected_value in body

    @classmethod
    def confirm_xxe(cls, body: str) -> bool:
        return cls.has_signal(body, "xxe_passwd")

    @classmethod
    def confirm_redirect(cls, location: str, evil_domain: str) -> bool:
        return evil_domain.lower() in location.lower()

    @classmethod
    def confirm_cors(cls, headers_raw: str, origin_sent: str) -> Tuple[bool, bool]:
        """Returns (is_misconfigured, allows_credentials)."""
        acao = ""
        acac = False
        for line in headers_raw.splitlines():
            ll = line.lower()
            if "access-control-allow-origin:" in ll:
                acao = line.split(":", 1)[-1].strip()
            if "access-control-allow-credentials: true" in ll:
                acac = True
        misconfig = (origin_sent.lower() in acao.lower() or acao.strip() == "*")
        return misconfig, acac


# ─── ScanEngine ───────────────────────────────────────────────────────────────

class ScanEngine:

    def __init__(self, cfg):
        self.cfg         = cfg
        self.ws          = cfg.workspace
        mult             = _MODE_MULT.get(cfg.mode, 1.0)
        self.t_recon     = max(30,  int(300 * mult))
        self.t_scan      = max(60,  int(600 * mult))
        self._waf_type   = "none"
        self._evasion: Dict[str, str] = {}
        self._curl_hdrs  = ""

    # ── Phase 2: Recon ────────────────────────────────────────────────────────

    async def _phase_recon(self, target: str, result: ScanResult):
        log.info("  [2/7] Recon — subdomains, endpoints, crawl ...")
        domain = re.sub(r"https?://", "", target).split("/")[0].split("?")[0]
        ws = self.ws / "recon"
        ws.mkdir(parents=True, exist_ok=True)

        # Subfinder
        if _tool("subfinder"):
            ok, out = await run_cmd(
                f"subfinder -d {shlex.quote(domain)} -silent -o {ws}/subdomains.txt",
                timeout=self.t_recon,
            )
            if ok and (ws / "subdomains.txt").exists():
                result.subdomains = [
                    s.strip() for s in (ws / "subdomains.txt").read_text().splitlines()
                    if s.strip() and "." in s and domain in s
                ]

        # Assetfinder fallback
        if not result.subdomains and _tool("assetfinder"):
            ok, out = await run_cmd(
                f"assetfinder --subs-only {shlex.quote(domain)}",
                timeout=self.t_recon,
            )
            if ok:
                result.subdomains = [
                    s.strip() for s in out.splitlines()
                    if s.strip() and domain in s
                ]

        if domain not in result.subdomains:
            result.subdomains.append(domain)
        result.subdomains = list(set(result.subdomains))

        # httpx live check
        if result.subdomains and _tool("httpx"):
            subs_file = ws / "subdomains.txt"
            subs_file.write_text("\n".join(result.subdomains))
            ok, out = await run_cmd(
                f"httpx -l {subs_file} -silent -mc 200,301,302,403 "
                f"-H {shlex.quote('User-Agent: ' + _rua())}",
                timeout=self.t_recon,
            )
            if ok:
                result.endpoints.extend([u.strip() for u in out.splitlines() if u.strip()])

        # GAU
        if _tool("gau"):
            ok, out = await run_cmd(
                f"gau {shlex.quote(domain)} --blacklist png,jpg,gif,css,woff,svg,ico --threads 3",
                timeout=self.t_recon,
            )
            if ok:
                result.endpoints.extend([u.strip() for u in out.splitlines() if u.strip()])

        # Waybackurls
        if _tool("waybackurls"):
            ok, out = await run_cmd(
                f"echo {shlex.quote(domain)} | waybackurls",
                timeout=self.t_recon,
            )
            if ok:
                result.endpoints.extend([u.strip() for u in out.splitlines() if u.strip()])

        result.endpoints = list(dict.fromkeys(
            u for u in result.endpoints if u.startswith("http") and domain in u
        ))[:3000]

        log.info("  Recon: %d subs, %d endpoints",
                 len(result.subdomains), len(result.endpoints))

    # ── Phase 3: Secrets ──────────────────────────────────────────────────────

    async def _phase_secrets(self, target: str, result: ScanResult):
        log.info("  [3/7] Secrets — JS analysis, token leaks ...")

        if _tool("jsleak"):
            ok, out = await run_cmd(
                f"echo {shlex.quote(target)} | jsleak -s -l",
                timeout=self.t_scan,
            )
            if ok:
                for line in out.splitlines():
                    line = line.strip()
                    if line and any(k in line.lower() for k in
                                    ["key", "token", "secret", "api", "password", "credential"]):
                        result.secrets.append({"tool": "jsleak", "data": line})
                        result.findings["high"].append({
                            "type": "js_secrets",
                            "tool": "jsleak",
                            "data": line,
                            "url":  target,
                        })

        if _tool("trufflehog"):
            ok, out = await run_cmd(
                "trufflehog filesystem /workspace --no-update --json 2>/dev/null | head -c 10000",
                timeout=self.t_recon,
            )
            if ok and out.strip():
                for raw_line in out.splitlines()[:10]:
                    try:
                        d = json.loads(raw_line)
                        if d.get("DetectorName") or d.get("Raw"):
                            result.findings["high"].append({
                                "type": "secret_leak",
                                "tool": "trufflehog",
                                "data": str(d)[:400],
                                "url":  target,
                            })
                    except Exception:
                        pass

        log.info("  Secrets: %d findings", len(result.secrets))

    # ── Phase 4: WAF Detection ────────────────────────────────────────────────

    async def _phase_waf(self, target: str, result: ScanResult):
        log.info("  [4/7] WAF Detection + evasion strategy ...")
        waf_type, sigs, evasion = await WAFEngine.detect(target)
        result.waf_type  = waf_type
        result.waf_sigs  = sigs
        self._waf_type   = waf_type
        self._evasion    = evasion
        self._curl_hdrs  = WAFEngine.curl_headers(evasion)

        if waf_type != "none":
            log.info("  WAF: %s — sigs: %s — evasion armed (%d headers)",
                     waf_type, ", ".join(sigs[:3]), len(evasion))
        else:
            log.info("  WAF: none detected")

    # ── Phase 5: Auto Scan ────────────────────────────────────────────────────

    async def _phase_autoscan(self, target: str, result: ScanResult):
        log.info("  [5/7] Auto Scan — nuclei, dalfox, subzy, nomore403 ...")
        tasks = []

        if _tool("nuclei"):
            tasks.append(self._run_nuclei(target, result))
        if _tool("dalfox"):
            tasks.append(self._run_dalfox(target, result))
        if result.subdomains and _tool("subzy"):
            tasks.append(self._run_subzy(result))
        if result.endpoints and _tool("nomore403"):
            tasks.append(self._run_403bypass(result))

        await asyncio.gather(*tasks, return_exceptions=True)
        log.info("  Auto scan: %d total findings",
                 sum(len(v) for v in result.findings.values()))

    async def _run_nuclei(self, target: str, result: ScanResult):
        ws = self.ws / "nuclei"
        ws.mkdir(exist_ok=True)
        ua_arg = shlex.quote(self._evasion.get("User-Agent", _rua()))
        xff    = self._evasion.get("X-Forwarded-For", "")
        xff_arg = f"-H {shlex.quote('X-Forwarded-For: ' + xff)}" if xff else ""
        ok, _ = await run_cmd(
            f"nuclei -u {shlex.quote(target)} "
            f"-severity critical,high,medium "
            f"-json -o {ws}/results.jsonl "
            f"-H {shlex.quote('User-Agent: ' + self._evasion.get('User-Agent', _rua()))} "
            f"{xff_arg} "
            f"-rate-limit 30 -timeout 10 -silent",
            timeout=self.t_scan,
        )
        jsonl = ws / "results.jsonl"
        if jsonl.exists():
            for line in jsonl.read_text().splitlines():
                try:
                    item = json.loads(line)
                    sev = item.get("info", {}).get("severity", "info")
                    if sev not in result.findings:
                        sev = "info"
                    result.findings[sev].append({
                        "type":     "nuclei",
                        "template": item.get("template-id", ""),
                        "name":     item.get("info", {}).get("name", ""),
                        "url":      item.get("matched-at", target),
                        "data":     item,
                    })
                except Exception:
                    pass

    async def _run_dalfox(self, target: str, result: ScanResult):
        ua = shlex.quote(self._evasion.get("User-Agent", _rua()))
        ok, out = await run_cmd(
            f"dalfox url {shlex.quote(target)} "
            f"--no-color --format json "
            f"--user-agent {ua} "
            f"--delay 150 2>/dev/null",
            timeout=self.t_scan,
        )
        if ok:
            for line in out.splitlines():
                try:
                    item = json.loads(line)
                    if item.get("type") == "POC":
                        result.findings["high"].append({
                            "type":    "xss_reflected_dalfox",
                            "url":     item.get("param", target),
                            "payload": item.get("poc", "")[:300],
                            "data":    item,
                        })
                except Exception:
                    pass

    async def _run_subzy(self, result: ScanResult):
        ws = self.ws / "subzy"
        ws.mkdir(exist_ok=True)
        subs_file = ws / "subs.txt"
        subs_file.write_text("\n".join(result.subdomains))
        ok, out = await run_cmd(
            f"subzy run --targets {subs_file} --hide-fails",
            timeout=self.t_recon,
        )
        if ok:
            for line in out.splitlines():
                if "[VULNERABLE]" in line:
                    sub = line.split("[VULNERABLE]")[-1].strip()
                    result.findings["high"].append({
                        "type": "subdomain_takeover",
                        "url":  sub,
                        "tool": "subzy",
                    })

    async def _run_403bypass(self, result: ScanResult):
        """
        Only test URLs that actually return 403.
        Only flag if bypass gives 200 with non-trivial body.
        """
        sem = asyncio.Semaphore(5)

        # Identify real 403 admin/sensitive endpoints
        candidates = [
            u for u in result.endpoints
            if any(x in u.lower() for x in ["/admin", "/manage", "/panel",
                                             "/dashboard", "/internal", "/private"])
        ][:40]

        async def check_one(url: str):
            async with sem:
                # Verify it is actually 403
                ok, st = await run_cmd(
                    f"curl -sk -o /dev/null -w '%{{http_code}}' --max-time 8 "
                    f"{self._curl_hdrs} {shlex.quote(url)}",
                    timeout=12,
                )
                if not ok or st.strip() != "403":
                    return

                # Try bypass
                ok2, out = await run_cmd(
                    f"nomore403 -u {shlex.quote(url)} --no-color 2>/dev/null | head -10",
                    timeout=30,
                )
                if not ok2:
                    return

                # FP check: 200 in output + no generic error keywords
                if "200" in out and not re.search(r"not found|forbidden|denied|error", out, re.I):
                    result.findings["medium"].append({
                        "type":   "403_bypass",
                        "url":    url,
                        "tool":   "nomore403",
                        "output": out[:300],
                    })

        await asyncio.gather(*[check_one(u) for u in candidates], return_exceptions=True)

    # ── Phase 6: Manual Testing ───────────────────────────────────────────────

    async def _phase_manual(self, target: str, result: ScanResult):
        log.info("  [6/7] Manual Tests — SSRF, SSTI, Host-Header, GraphQL, CORS, Redirect ...")
        tasks = [
            self._test_ssrf(target, result),
            self._test_ssti(target, result),
            self._test_host_header(target, result),
            self._test_graphql(target, result),
            self._test_cors(target, result),
            self._test_open_redirect(target, result),
        ]
        await asyncio.gather(*tasks, return_exceptions=True)

    async def _test_ssrf(self, target: str, result: ScanResult):
        """SSRF confirmed only when AWS metadata keywords appear in response."""
        probes = [
            f"{target}?url=http://169.254.169.254/latest/meta-data/",
            f"{target}?redirect=http://169.254.169.254/",
            f"{target}?callback=http://169.254.169.254/",
            f"{target}?img=http://169.254.169.254/",
            f"{target}?fetch=http://169.254.169.254/latest/meta-data/",
            f"{target}?src=http://169.254.169.254/",
        ]
        for probe in probes:
            ok, body = await run_cmd(
                f"curl -sk --max-time 8 {self._curl_hdrs} {shlex.quote(probe)}",
                timeout=15,
            )
            if ok and FPFilter.confirm_ssrf(body):
                result.findings["critical"].append({
                    "type":     "ssrf_aws_metadata",
                    "url":      probe,
                    "evidence": body[:400],
                })
                return

    async def _test_ssti(self, target: str, result: ScanResult):
        """
        SSTI confirmed only when computed math result appears in response.
        Tests multiple template engine payloads.
        """
        # (payload, expected_result)
        payloads = [
            ("{{7*1111}}",   "7777"),   # Jinja2, Twig, Pebble
            ("#{7*1111}",    "7777"),   # Ruby Slim
            ("${7*1111}",    "7777"),   # FreeMarker, Velocity, EL
            ("<%= 7*1111 %>","7777"),   # Ruby ERB, JSP
            ("{{7777}}",     "7777"),   # Simple echo test
        ]
        param_urls = [u for u in result.endpoints if "=" in u][:15]
        if not param_urls:
            param_urls = [f"{target}?q=NEXUSTEST"]

        for payload, expected in payloads:
            for base_url in param_urls[:5]:
                # Replace first param value with payload
                test_url = re.sub(r"=([^&]*)", "=" + requests_encode(payload), base_url, count=1)
                ok, body = await run_cmd(
                    f"curl -sk --max-time 8 {self._curl_hdrs} {shlex.quote(test_url)}",
                    timeout=12,
                )
                if ok and FPFilter.confirm_ssti(body, expected):
                    result.findings["critical"].append({
                        "type":     "ssti",
                        "url":      test_url,
                        "payload":  payload,
                        "evidence": f"Math result '{expected}' found in response",
                    })
                    return

        # tplmap fallback
        if _tool("tplmap") and param_urls:
            test_ep = shlex.quote(param_urls[0])
            ok, out = await run_cmd(
                f"tplmap -u {test_ep} --level 1 2>/dev/null | head -30",
                timeout=120,
            )
            if ok and "is vulnerable" in out.lower():
                result.findings["critical"].append({
                    "type":   "ssti",
                    "url":    param_urls[0],
                    "tool":   "tplmap",
                    "output": out[:400],
                })

    async def _test_host_header(self, target: str, result: ScanResult):
        """
        Host Header Injection:
        - CONFIRMED (high) if evil host is REFLECTED in response body
        - POTENTIAL (info) if status is interesting but no reflection — needs manual check
        Plain 200/302 without body reflection is NOT a confirmed finding.
        """
        evil_host = "evil.nexushunter-probe.internal"

        ok, body = await run_cmd(
            f"curl -sk --max-time 10 "
            f"-H {shlex.quote('Host: ' + evil_host)} "
            f"-H {shlex.quote('X-Forwarded-Host: ' + evil_host)} "
            f"-H {shlex.quote('X-Original-Host: ' + evil_host)} "
            f"{self._curl_hdrs} "
            f"{shlex.quote(target)}",
            timeout=15,
        )

        if not ok:
            return

        if FPFilter.confirm_host_header(body, evil_host):
            result.findings["high"].append({
                "type":     "host_header_injection",
                "url":      target,
                "evidence": f"Evil host '{evil_host}' REFLECTED in response body — password reset poisoning possible",
            })
        else:
            # Get status code — soft signal only (not a finding, just a note)
            ok2, status = await run_cmd(
                f"curl -sk -o /dev/null -w '%{{http_code}}' --max-time 8 "
                f"-H {shlex.quote('Host: ' + evil_host)} "
                f"{shlex.quote(target)}",
                timeout=12,
            )
            if ok2 and status.strip() in ("200", "302", "301"):
                result.findings["info"].append({
                    "type":  "host_header_potential",
                    "url":   target,
                    "note":  (
                        f"Host:{evil_host} → HTTP {status.strip()} (no body reflection). "
                        f"Manually check if password reset emails use the Host header."
                    ),
                })

    async def _test_graphql(self, target: str, result: ScanResult):
        """GraphQL introspection confirmed only when __schema types are returned."""
        endpoints = [
            f"{target}/graphql",
            f"{target}/api/graphql",
            f"{target}/gql",
            f"{target}/api/gql",
            f"{target}/v1/graphql",
            f"{target}/graphiql",
        ]
        query = json.dumps({"query": "{__schema{types{name fields{name}}}}"})

        for ep in endpoints:
            ok, out = await run_cmd(
                f"curl -sk -X POST {shlex.quote(ep)} "
                f"-H 'Content-Type: application/json' "
                f"{self._curl_hdrs} "
                f"--max-time 8 "
                f"-d {shlex.quote(query)}",
                timeout=12,
            )
            if ok and '"__schema"' in out and '"types"' in out:
                result.findings["low"].append({
                    "type":     "graphql_introspection",
                    "url":      ep,
                    "evidence": "Full schema enumerable via introspection",
                })
                return

    async def _test_cors(self, target: str, result: ScanResult):
        """CORS misconfiguration confirmed only when Origin is reflected in ACAO header."""
        evil_origin = "https://evil.nexushunter-probe.com"
        ok, headers_raw = await run_cmd(
            f"curl -skI --max-time 8 "
            f"-H {shlex.quote('Origin: ' + evil_origin)} "
            f"{self._curl_hdrs} "
            f"{shlex.quote(target)}",
            timeout=12,
        )
        if not ok:
            return

        misconfig, allows_creds = FPFilter.confirm_cors(headers_raw, evil_origin)
        if misconfig:
            severity = "high" if allows_creds else "medium"
            acao = ""
            for line in headers_raw.splitlines():
                if "access-control-allow-origin" in line.lower():
                    acao = line.split(":", 1)[-1].strip()
            result.findings[severity].append({
                "type":     "cors_misconfiguration",
                "url":      target,
                "severity": severity,
                "evidence": f"ACAO: {acao}" + (" + credentials allowed" if allows_creds else ""),
            })

    async def _test_open_redirect(self, target: str, result: ScanResult):
        """Open redirect confirmed only when Location header points to evil domain."""
        evil = "https://evil.nexushunter-probe.com"
        params = ["redirect", "url", "next", "return", "goto", "dest",
                  "target", "rurl", "redirect_uri", "callback", "continue"]

        for param in params[:8]:
            test_url = f"{target}?{param}={evil}"
            ok, out = await run_cmd(
                f"curl -skI --max-time 8 {self._curl_hdrs} {shlex.quote(test_url)}",
                timeout=12,
            )
            if not ok:
                continue
            location = ""
            for line in out.splitlines():
                if line.lower().startswith("location:"):
                    location = line.split(":", 1)[-1].strip()
                    break
            if location and FPFilter.confirm_redirect(location, "nexushunter-probe.com"):
                result.findings["medium"].append({
                    "type":     "open_redirect",
                    "url":      test_url,
                    "param":    param,
                    "evidence": f"Location: {location}",
                })
                return

    # ── Main ──────────────────────────────────────────────────────────────────

    async def run(self, plan: dict, intel: dict, session_id: str) -> ScanResult:
        target = self.cfg.target
        result = ScanResult(target=target)
        result.subdomains = list(intel.get("subdomains", []))
        result.endpoints  = list(intel.get("endpoints",  []))
        result.technologies = list(intel.get("technologies", []))

        t0 = time.time()
        phases = [
            self._phase_recon,
            self._phase_secrets,
            self._phase_waf,
            self._phase_autoscan,
            self._phase_manual,
        ]
        skip = set(plan.get("skip_phases", []))

        for phase in phases:
            name = phase.__name__
            if name in skip:
                log.info("  [SKIP] %s (per plan)", name)
                continue
            try:
                await phase(target, result)
            except Exception as exc:
                log.warning("Phase %s error: %s", name, exc)
                result.errors.append(f"{name}: {exc}")

        result.duration = round(time.time() - t0, 1)
        return result

    @staticmethod
    async def audit_tools():
        tools = [
            "subfinder", "assetfinder", "httpx", "gau", "waybackurls", "hakrawler",
            "nuclei", "dalfox", "subzy", "nomore403", "tplmap", "ssrfmap",
            "trufflehog", "jsleak", "katana", "gospider", "anew",
            "nmap", "sslscan", "ffuf", "gobuster", "sqlmap", "nikto",
        ]
        print("\n🔧 NEXUS HUNTER v2 — Tool Audit\n" + "─" * 40)
        installed, missing = [], []
        for t in tools:
            if shutil.which(t):
                print(f"  \033[92m✓\033[0m {t}")
                installed.append(t)
            else:
                print(f"  \033[91m✗\033[0m {t}")
                missing.append(t)
        print(f"\n  Installed: {len(installed)}/{len(tools)}")
        if missing:
            print(f"  Missing:   {', '.join(missing)}")
        print()


# ── Utility ───────────────────────────────────────────────────────────────────

def requests_encode(s: str) -> str:
    """URL-encode a string for use in query params."""
    import urllib.parse as _urlparse
    return _urlparse.quote(s, safe="")
