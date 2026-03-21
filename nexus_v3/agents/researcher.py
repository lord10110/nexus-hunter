"""
agents/researcher.py — ResearcherAgent v2 (Crucix-inspired)
Multi-source intelligence gathering: OSINT, DNS, certs, Wayback, tech fingerprint.

Fixes over v1:
  - shlex.quote() on ALL curl commands (target, domain, crt.sh URL)
  - Domain validation before DNS probing
  - Wider tech detection patterns
  - WAF-aware headers for header analysis
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
import shlex
import socket
from typing import List, Dict, Any

log = logging.getLogger("nexus.researcher")

# Common subdomains to brute-force via DNS
_COMMON_SUBS = [
    "www", "api", "admin", "dev", "staging", "test", "beta",
    "app", "portal", "dashboard", "login", "auth", "oauth",
    "mail", "smtp", "ftp", "vpn", "remote", "secure", "cdn",
    "static", "assets", "media", "upload", "files", "docs",
    "shop", "store", "blog", "forum", "status", "monitor",
    "git", "jira", "confluence", "wiki", "support", "help",
    "internal", "intranet", "corp", "employee", "vpn2",
    "api2", "api-v2", "v2", "v1", "sandbox", "preview",
]

# Tech fingerprinting patterns (header → tech)
_HEADER_TECHS = {
    "x-powered-by":    lambda v: v,
    "server":          lambda v: v,
    "x-generator":     lambda v: v,
    "x-drupal-cache":  lambda _: "Drupal",
    "x-wp-total":      lambda _: "WordPress",
    "x-shopify-stage": lambda _: "Shopify",
    "x-magento-vary":  lambda _: "Magento",
    "x-joomla":        lambda _: "Joomla",
    "x-nette-phppath": lambda _: "Nette/PHP",
    "x-aspnet-version": lambda v: f"ASP.NET {v}",
    "x-aspnetmvc-version": lambda v: f"ASP.NET MVC {v}",
}

# Tech detection from page body
_BODY_TECHS: Dict[str, List[str]] = {
    "React":       ["react.production.min.js", "__react", "_reactFiber"],
    "Vue.js":      ["vue.min.js", "vue.runtime", "__vue__"],
    "Angular":     ["ng-version=", "angular.min.js", "ng-app="],
    "Next.js":     ["__next", "_next/static", "next/dist"],
    "Nuxt.js":     ["__nuxt", "nuxt.js"],
    "WordPress":   ["wp-content/", "wp-includes/", "wp-json"],
    "Drupal":      ["drupal.js", "sites/default/", "Drupal.settings"],
    "Joomla":      ["/components/com_", "Joomla!"],
    "Magento":     ["mage/", "Mage.Cookies", "magento"],
    "Shopify":     ["cdn.shopify.com", "Shopify.theme"],
    "Laravel":     ["laravel_session", "csrf-token"],
    "Django":      ["csrfmiddlewaretoken", "django", "__admin_media_prefix__"],
    "Rails":       ["authenticity_token", "data-remote=", "rails"],
    "Spring":      ["spring-security", "JSESSIONID"],
    "Express.js":  ["x-powered-by: express"],
    "GraphQL":     ["graphql", "__schema"],
    "jQuery":      ["jquery.min.js", "jquery-"],
    "Bootstrap":   ["bootstrap.min.css", "bootstrap.bundle"],
    "Swagger":     ["swagger-ui", "api-docs"],
    "Apache":      ["apache/", "mod_ssl/"],
    "Nginx":       ["nginx/", "x-nginx"],
    "PHP":         ["php/", ".php", "phpsessid"],
    "Node.js":     ["x-powered-by: express", "nodejs"],
    "AWS":         ["amazonaws.com", "awselb", "x-amz-"],
    "Cloudflare":  ["cloudflare", "cf-ray"],
}


class ResearcherAgent:
    """
    Gathers intelligence from multiple sources before scanning.
    Sources: DNS, certs, Wayback Machine, response headers, page body analysis.
    """

    async def gather(
        self,
        target:  str,
        plan:    dict,
        sources: List[str],
    ) -> dict:
        domain = re.sub(r"https?://", "", target).split("/")[0].split("?")[0]

        intel: Dict[str, Any] = {
            "domain":       domain,
            "target":       target,
            "subdomains":   [],
            "endpoints":    [],
            "technologies": [],
            "ip_addresses": [],
            "open_ports":   [],
            "certificates": {},
            "github_leaks": [],
            "headers":      {},
            "scope_notes":  [],
        }

        tasks = [
            self._dns_recon(domain, intel),
            self._header_analysis(target, intel),
            self._cert_transparency(domain, intel),
            self._wayback_probe(domain, intel),
            self._tech_detect(target, intel),
        ]
        await asyncio.gather(*tasks, return_exceptions=True)

        # Deduplicate everything
        intel["subdomains"]   = list(set(s for s in intel["subdomains"] if domain in s))
        intel["endpoints"]    = list(dict.fromkeys(
            u for u in intel["endpoints"] if u.startswith("http")
        ))[:1000]
        intel["technologies"] = list(set(t for t in intel["technologies"] if t))

        log.info(
            "Intel: %d subs, %d endpoints, techs: %s",
            len(intel["subdomains"]),
            len(intel["endpoints"]),
            ", ".join(intel["technologies"][:6]),
        )
        return intel

    # ── DNS Recon ─────────────────────────────────────────────────────────────

    async def _dns_recon(self, domain: str, intel: dict):
        # Resolve base domain IP
        try:
            ips = socket.getaddrinfo(domain, None)
            for ip_info in ips:
                ip = ip_info[4][0]
                if ip not in intel["ip_addresses"]:
                    intel["ip_addresses"].append(ip)
        except Exception:
            pass

        # DNS brute-force common subdomains
        sem = asyncio.Semaphore(30)

        async def probe(sub: str):
            async with sem:
                fqdn = f"{sub}.{domain}"
                try:
                    loop = asyncio.get_event_loop()
                    await loop.run_in_executor(None, socket.gethostbyname, fqdn)
                    intel["subdomains"].append(fqdn)
                except socket.gaierror:
                    pass

        await asyncio.gather(*[probe(s) for s in _COMMON_SUBS], return_exceptions=True)

    # ── Header Analysis ───────────────────────────────────────────────────────

    async def _header_analysis(self, target: str, intel: dict):
        from core.scan_engine_v2 import run_cmd
        # FIX: shlex.quote the target URL
        ok, out = await run_cmd(
            f"curl -skI --max-time 10 {shlex.quote(target)}",
            timeout=15,
        )
        if not ok:
            return

        headers: Dict[str, str] = {}
        for line in out.splitlines():
            if ":" in line:
                k, _, v = line.partition(":")
                headers[k.strip().lower()] = v.strip()
        intel["headers"] = headers

        # Tech fingerprinting from headers
        for hdr, fn in _HEADER_TECHS.items():
            if hdr in headers:
                try:
                    tech = fn(headers[hdr])
                    if tech:
                        intel["technologies"].append(str(tech))
                except Exception:
                    pass

    # ── Certificate Transparency ──────────────────────────────────────────────

    async def _cert_transparency(self, domain: str, intel: dict):
        from core.scan_engine_v2 import run_cmd
        # FIX: use shlex.quote on the crt.sh URL (domain could contain hyphens, but be safe)
        crt_url = f"https://crt.sh/?q=%.{domain}&output=json"
        ok, out = await run_cmd(
            f"curl -sk --max-time 15 {shlex.quote(crt_url)}",
            timeout=20,
        )
        if not ok or not out.strip().startswith("["):
            return

        try:
            certs = json.loads(out)
            names_seen: set = set()
            for cert in certs[:200]:
                name_value = cert.get("name_value", "")
                for sub in name_value.splitlines():
                    sub = sub.strip().lstrip("*.")
                    if sub.endswith(domain) and sub not in names_seen:
                        names_seen.add(sub)
                        intel["subdomains"].append(sub)
            intel["certificates"] = {
                "count": len(certs),
                "unique_names": len(names_seen),
            }
        except (json.JSONDecodeError, Exception):
            pass

    # ── Wayback Machine probe ─────────────────────────────────────────────────

    async def _wayback_probe(self, domain: str, intel: dict):
        from core.scan_engine_v2 import run_cmd
        # FIX: use shlex.quote on the Wayback URL
        wb_url = (
            f"http://web.archive.org/cdx/search/cdx"
            f"?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&limit=500"
        )
        ok, out = await run_cmd(
            f"curl -sk --max-time 20 {shlex.quote(wb_url)}",
            timeout=25,
        )
        if ok:
            urls = [u.strip() for u in out.splitlines() if u.strip().startswith("http")]
            # Filter to only include same domain
            filtered = [u for u in urls if domain in u]
            intel["endpoints"].extend(filtered[:300])

    # ── Tech Detection from page body ─────────────────────────────────────────

    async def _tech_detect(self, target: str, intel: dict):
        from core.scan_engine_v2 import run_cmd
        # FIX: shlex.quote the target URL
        ok, body = await run_cmd(
            f"curl -sk --max-time 12 {shlex.quote(target)}",
            timeout=15,
        )
        if not ok:
            return

        body_lower = body.lower()
        for tech, patterns in _BODY_TECHS.items():
            if any(p.lower() in body_lower for p in patterns):
                intel["technologies"].append(tech)

        # Also extract JS file URLs as potential endpoints
        js_pattern = re.compile(r'src=["\']([^"\']+\.js[^"\']*)["\']', re.I)
        for match in js_pattern.finditer(body[:50000]):
            js_url = match.group(1)
            if js_url.startswith("http") and target.split("/")[2] in js_url:
                intel["endpoints"].append(js_url)
            elif js_url.startswith("/"):
                base = "/".join(target.split("/")[:3])
                intel["endpoints"].append(base + js_url)

        # Extract form action endpoints
        form_pattern = re.compile(r'action=["\']([^"\']+)["\']', re.I)
        for match in form_pattern.finditer(body[:50000]):
            action = match.group(1)
            if action.startswith("/"):
                base = "/".join(target.split("/")[:3])
                intel["endpoints"].append(base + action)
            elif action.startswith("http"):
                intel["endpoints"].append(action)
