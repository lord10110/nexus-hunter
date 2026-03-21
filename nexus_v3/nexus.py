#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════════╗
║              NEXUS HUNTER v3.0 OMNI                                  ║
║  AI-Powered Autonomous Bug Bounty System                             ║
║                                                                      ║
║  New in v3.0:                                                        ║
║   🎼 Maestro Resource Manager   — live CPU/RAM/GPU guard            ║
║   🧠 Hierarchical AI Engine     — Claude→Groq→Gemini→Ollama→Rules   ║
║   📚 Knowledge Distillation     — cloud AI teaches local model       ║
║   ⛓  Graph Chain Engine         — dynamic chains via networkx        ║
║   🔧 Tool Orchestrator          — 20+ tools, graceful fallback       ║
║   📢 Multi-Channel Notifier     — Discord/Slack/TG/Email/File        ║
║   🔐 Encrypted Knowledge DB     — AES-256-GCM SQLite                ║
╚══════════════════════════════════════════════════════════════════════╝
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import re
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Any

# ── Internal modules ──────────────────────────────────────────────────────────
# ── Load .env automatically ───────────────────────────────────────────────────
try:
    from dotenv import load_dotenv
    load_dotenv(dotenv_path=Path(__file__).parent / ".env", override=True)
except ImportError:
    pass

from core.maestro      import MaestroResourceManager, MaestroConfig, SystemState
from core.orchestrator import ToolOrchestrator, audit_tools
from core.notifier     import NotificationEngine
from core.bounty_intel import BountyIntel, Platform
from agents.ai_omni    import OmniAIEngine
from agents.graph_engine import GraphChainEngine
from agents.planner    import PlannerAgent
from agents.researcher import ResearcherAgent
from agents.reporter   import ReporterAgent
from memory.knowledge  import KnowledgeBase
from memory.learner    import LearningEngine
from reports.generator import ReportGenerator
from integrations.platforms import PlatformManager

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s \033[36m%(name)-20s\033[0m %(levelname)-8s %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("nexus")

BANNER = """
\033[91m
███╗   ██╗███████╗██╗  ██╗██╗   ██╗███████╗    ██╗  ██╗██╗   ██╗███╗   ██╗████████╗███████╗██████╗
████╗  ██║██╔════╝╚██╗██╔╝██║   ██║██╔════╝    ██║  ██║██║   ██║████╗  ██║╚══██╔══╝██╔════╝██╔══██╗
██╔██╗ ██║█████╗   ╚███╔╝ ██║   ██║███████╗    ███████║██║   ██║██╔██╗ ██║   ██║   █████╗  ██████╔╝
██║╚██╗██║██╔══╝   ██╔██╗ ██║   ██║╚════██║    ██╔══██║██║   ██║██║╚██╗██║   ██║   ██╔══╝  ██╔══██╗
██║ ╚████║███████╗██╔╝ ██╗╚██████╔╝███████║    ██║  ██║╚██████╔╝██║ ╚████║   ██║   ███████╗██║  ██║
╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝ ╚═════╝ ╚══════╝    ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝   ╚═╝   ╚══════╝╚═╝  ╚═╝
\033[0m
\033[33m        v3.0 OMNI — Maestro · Hierarchical AI · Graph Chains · Knowledge Distillation\033[0m
"""


@dataclass
class NexusConfig:
    target:        str
    mode:          str  = "standard"
    platform:      str  = "intigriti"
    workspace:     Path = field(default_factory=lambda: Path.home() / "nexus_workspace")
    enable_ai:     bool = True
    learn:         bool = True
    notify:        bool = False
    auto_submit:   bool = False
    report_format: str  = "all"
    output_dir:    Optional[Path] = None


@dataclass
class NexusResult:
    target:          str
    session_id:      str
    started_at:      str
    finished_at:     str
    duration_sec:    float
    plan:            dict
    intel:           dict
    nuclei_findings: List[dict]
    all_findings:    Dict[str, List]
    chains:          List[dict]
    ai_analysis:     dict
    bounty_est:      dict
    reports:         dict
    notifications:   Dict[str, bool]
    tool_summary:    dict
    learned:         bool
    maestro_alerts:  List[str]
    ai_engine_used:  str
    memory_stats:    dict


class NexusHunter:
    """
    Main controller — v3.0 OMNI pipeline.

    Phases:
      0. Maestro starts        → background resource monitor
      1. Scope check           → Intigriti/YesWeHack API
      2. AI Planning           → scan strategy
      3. OSINT Research        → DNS, certs, Wayback, headers
      4. Subdomain enumeration → subfinder/amass/assetfinder + DNS fallback
      5. HTTP probe            → httpx — find live hosts
      6. URL discovery         → gau/waybackurls/katana
      7. Nuclei scan           → template-based vulnerability scan
      8. JS secret scan        → jsleak/trufflehog
      9. Subdomain takeover    → subzy
     10. Graph chain engine    → dynamic chain discovery
     11. AI analysis           → hierarchical AI (Claude→Groq→Gemini→Ollama→Rules)
     12. Report generation     → HTML + Markdown + JSON
     13. Learning              → save to encrypted knowledge DB
     14. Notifications         → all configured channels
     15. Auto-submit           → platform API (if enabled)
    """

    def __init__(self, cfg: NexusConfig):
        self.cfg = cfg
        cfg.workspace.mkdir(parents=True, exist_ok=True)
        (cfg.workspace / "reports").mkdir(exist_ok=True)

        self.session_id = f"nexus_{int(time.time())}"

        # Core components
        self.maestro   = MaestroResourceManager()
        self.kb        = KnowledgeBase(cfg.workspace / "knowledge.db")
        self.learner   = LearningEngine(self.kb)
        self.planner   = PlannerAgent(self.kb)
        self.research  = ResearcherAgent()
        self.reporter  = ReporterAgent()
        self.tools     = ToolOrchestrator(cfg.workspace / "tool_runs")
        self.notifier  = NotificationEngine(cfg.workspace)
        self.bounty    = BountyIntel(Platform(cfg.platform))
        self.gen       = ReportGenerator(cfg.workspace / "reports")
        self.platforms = PlatformManager()
        self.ai        = OmniAIEngine(str(cfg.workspace))
        self.graph     = GraphChainEngine()

        # Extract domain
        self.domain = re.sub(r"https?://", "", cfg.target).split("/")[0].split(":")[0]

    # ── Phase 0: Maestro ──────────────────────────────────────────────────────

    async def _start_maestro(self) -> asyncio.Task:
        task = asyncio.create_task(self.maestro.monitor_heartbeat())
        await asyncio.sleep(0.5)  # Let first measurement complete
        log.info("[MAESTRO] %s", self.maestro.status_line())
        return task

    # ── Phase 1: Scope ────────────────────────────────────────────────────────

    async def _scope_check(self) -> Optional[dict]:
        configured = self.platforms.configured_platforms()
        if not configured:
            return None
        log.info("[SCOPE] Checking %s ...", ", ".join(configured))
        scope = await self.platforms.check_scope(self.domain)
        if scope:
            log.info("✅ In scope: %s / %s (bounty: €%d–€%d)",
                     scope.platform, scope.program_name,
                     scope.bounty_min, scope.bounty_max)
        else:
            log.info("ℹ️  Not found in configured platform programs")
        return scope.__dict__ if scope else None

    # ── Phase 2: Planning ─────────────────────────────────────────────────────

    async def _plan(self) -> dict:
        log.info("\033[94m[PHASE 2]\033[0m AI Planner ...")
        plan = await self.planner.create_plan(
            target=self.cfg.target, mode=self.cfg.mode,
            platform=self.cfg.platform,
            past_errors=self.kb.get_past_errors(self.cfg.target),
            past_vulns=self.kb.get_past_findings(self.cfg.target),
        )
        log.info("Plan: %d tasks", len(plan.get("tasks", [])))
        return plan

    # ── Phase 3: OSINT Research ───────────────────────────────────────────────

    async def _research(self, plan: dict) -> dict:
        log.info("\033[94m[PHASE 3]\033[0m OSINT — DNS, certs, headers, tech stack ...")
        intel = await self.research.gather(
            target=self.cfg.target, plan=plan,
            sources=["dns", "certs", "wayback", "headers", "tech"],
        )
        log.info("Intel: %d subs, %d endpoints, techs: %s",
                 len(intel.get("subdomains", [])),
                 len(intel.get("endpoints", [])),
                 ", ".join(intel.get("technologies", [])[:5]))
        return intel

    # ── Phase 4: Subdomain Enumeration ───────────────────────────────────────

    async def _enumerate_subs(self, intel: dict) -> List[str]:
        log.info("\033[94m[PHASE 4]\033[0m Subdomain enumeration ...")
        subs = set(intel.get("subdomains", []))
        new  = await self.tools.enumerate_subdomains(self.domain, self.cfg.mode)
        subs.update(new)
        subs.add(self.domain)
        found = sorted(subs)
        log.info("[RECON] Total subdomains: %d", len(found))
        return found

    # ── Phase 5: HTTP Probe ───────────────────────────────────────────────────

    async def _probe_http(self, subdomains: List[str]) -> List[dict]:
        log.info("\033[94m[PHASE 5]\033[0m HTTP probe — finding live hosts ...")
        live = await self.tools.probe_http(subdomains)
        log.info("[RECON] Live hosts: %d / %d", len(live), len(subdomains))
        return live

    # ── Phase 6: URL Discovery ────────────────────────────────────────────────

    async def _discover_urls(self, intel: dict) -> List[str]:
        log.info("\033[94m[PHASE 6]\033[0m URL discovery — gau/wayback/katana ...")
        urls = set(intel.get("endpoints", []))
        new  = await self.tools.discover_urls(self.cfg.target, self.cfg.mode)
        urls.update(new)
        found = sorted(urls)
        log.info("[RECON] URLs collected: %d", len(found))
        return found

    # ── Phase 7: Nuclei Scan ──────────────────────────────────────────────────

    async def _nuclei_scan(self) -> List[dict]:
        log.info("\033[94m[PHASE 7]\033[0m Nuclei template scan ...")
        raw = await self.tools.run_nuclei(self.cfg.target, self.cfg.mode)

        findings = []
        for item in raw:
            # Parse nuclei JSON output into standard finding format
            info = item.get("info", {})
            findings.append({
                "type":      "nuclei",
                "template":  item.get("template-id", "unknown"),
                "name":      info.get("name", ""),
                "url":       item.get("matched-at", self.cfg.target),
                "severity":  info.get("severity", "info").lower(),
                "tags":      info.get("tags", []),
                "evidence":  item.get("extracted-results", []),
                "tool":      "nuclei",
                "confirmed": True,
            })

        log.info("[SCAN] Nuclei: %d findings", len(findings))
        return findings

    # ── Phase 8: JS Secrets ───────────────────────────────────────────────────

    async def _js_secrets(self, urls: List[str]) -> List[dict]:
        log.info("\033[94m[PHASE 8]\033[0m JS secret scan ...")
        return await self.tools.scan_js_secrets(urls)

    # ── Phase 9: Subdomain Takeover ───────────────────────────────────────────

    async def _takeover_check(self, subs: List[str]) -> List[dict]:
        log.info("\033[94m[PHASE 9]\033[0m Subdomain takeover check ...")
        return await self.tools.check_takeover(subs)

    # ── Phase 10: Graph Chains ────────────────────────────────────────────────

    def _build_chains(self, all_findings: Dict[str, List]) -> List[dict]:
        log.info("\033[94m[PHASE 10]\033[0m Graph chain engine ...")
        self.graph.ingest(all_findings)
        chains = self.graph.chains()
        log.info("[GRAPH] %d chains discovered", len(chains))
        return chains

    # ── Phase 11: AI Analysis ─────────────────────────────────────────────────

    async def _ai_analysis(self, all_findings: Dict[str, List],
                           chains: List[dict]) -> dict:
        log.info("\033[94m[PHASE 11]\033[0m AI Analysis — %s ...", self.ai.active_engine())

        total  = sum(len(v) for v in all_findings.values())
        crits  = len(all_findings.get("critical", []))
        bounty = 0
        breakdown = []

        # Enrich with CVSS + bounty estimates
        enriched = self.reporter.enrich_findings_with_cvss(all_findings)
        for sev, items in enriched.items():
            for f in items:
                est = self.bounty.estimate(f.get("type","nuclei"), sev, f)
                f["bounty_est"] = est
                bounty += est
                breakdown.append({"type":f.get("type","?"),"sev":sev,"url":f.get("url",""),"eur":est})

        # AI on top critical findings (respect Maestro)
        ai_insights: Dict[str, Any] = {}
        if self.cfg.enable_ai and SystemState.AI_ENABLED:
            top = (all_findings.get("critical", []) + all_findings.get("high", []))[:5]
            ai_results = []
            for f in top:
                ctx = json.dumps(f, default=str)[:800]
                r   = await self.ai.analyze(ctx, f.get("type", ""))
                ai_results.append(r)

            summary = await self.ai.executive_summary(all_findings, chains, self.cfg.target)
            ai_insights = {
                "executive_summary": summary,
                "top_findings_analysis": ai_results,
                "engine_used": self.ai.active_engine(),
                "memory_stats": self.ai.memory_stats(),
                "ai_powered": self.ai.active_engine() != "heuristics",
            }

        breakdown.sort(key=lambda x: x["eur"], reverse=True)
        analysis = {
            "total_findings": total,
            "attack_chains":  len(chains),
            "bounty_breakdown": breakdown[:10],
            "total_bounty_eur": bounty,
            "technologies":   [],
            "recommendations": [],
        }
        analysis.update(ai_insights)

        log.info("[AI] Bounty est: €%d | Engine: %s | Memory: %s memories",
                 bounty, self.ai.active_engine(), self.ai.memory_stats().get("count", 0))
        return analysis

    # ── Phase 12: Reports ─────────────────────────────────────────────────────

    async def _reports(self, plan, intel, chains, analysis) -> dict:
        log.info("\033[94m[PHASE 12]\033[0m Generating reports ...")

        # Build a mock ScanResult for the v2 report generator
        from core.scan_engine_v2 import ScanResult
        try:
            scan_mock = ScanResult(
                target=self.cfg.target,
                findings=analysis.get("_all_findings", {}),
                waf_type=intel.get("waf_type", "unknown"),
                technologies=intel.get("technologies", []),
                errors=set(),
            )
        except TypeError:
            scan_mock = ScanResult(
                findings=analysis.get("_all_findings", {}),
                waf_type=intel.get("waf_type", "unknown"),
                technologies=intel.get("technologies", []),
                errors=set(),
            )

        reports = await self.gen.generate_all(
            target=self.cfg.target, session=self.session_id,
            platform=self.cfg.platform,
            plan=plan, intel=intel, scan=scan_mock,
            chains=chains, analysis=analysis,
            formats=self.cfg.report_format,
        )
        for fmt, path in reports.items():
            log.info("  ✓ %s → %s", fmt.upper(), path)
        return reports

    # ── Phase 13: Learning ────────────────────────────────────────────────────

    async def _learn(self, result: NexusResult) -> bool:
        if not self.cfg.learn:
            return False
        log.info("\033[94m[PHASE 13]\033[0m Saving to encrypted knowledge base ...")
        await self.learner.process(result)
        return True

    # ── Phase 14: Notifications ───────────────────────────────────────────────

    async def _notify(self, all_findings, chains, bounty) -> Dict[str, bool]:
        if not self.cfg.notify:
            return {}
        log.info("\033[94m[PHASE 14]\033[0m Notifications ...")
        return await self.notifier.send(
            target=self.cfg.target, findings=all_findings, chains=chains,
            bounty=bounty, session_id=self.session_id,
        )

    # ── Main Run ──────────────────────────────────────────────────────────────

    async def run(self) -> NexusResult:
        print(BANNER)
        log.info("🎯 Target: %s | Mode: %s | Session: %s",
                 self.cfg.target, self.cfg.mode, self.session_id)
        log.info("🎼 Maestro: ON | 🧠 AI: %s | 📢 Notify: %s | 🔐 DB: %s",
                 self.ai.active_engine(),
                 "ON" if self.cfg.notify else "OFF",
                 "AES-256-GCM" if self.kb.encryption_enabled else "plaintext")

        t0 = time.time()
        started = datetime.now().isoformat()

        # Start Maestro background monitor
        maestro_task = await self._start_maestro()

        try:
            scope_info = await self._scope_check()
            plan       = await self._plan()
            intel      = await self._research(plan)
            subs       = await self._enumerate_subs(intel)
            live_hosts = await self._probe_http(subs)
            urls       = await self._discover_urls(intel)
            nuclei_r   = await self._nuclei_scan()
            js_r       = await self._js_secrets(urls)
            takeover_r = await self._takeover_check(subs)

            # Merge all findings by severity
            all_findings: Dict[str, List] = {
                "critical": [], "high": [], "medium": [], "low": [], "info": []
            }
            for f in nuclei_r + js_r + takeover_r:
                sev = f.get("severity", "info").lower()
                if sev not in all_findings:
                    sev = "info"
                all_findings[sev].append(f)

            chains   = self._build_chains(all_findings)
            analysis = await self._ai_analysis(all_findings, chains)
            analysis["_all_findings"] = all_findings

            reports  = await self._reports(plan, intel, chains, analysis)

            finished = datetime.now().isoformat()
            duration = round(time.time() - t0, 1)

            result = NexusResult(
                target=self.cfg.target, session_id=self.session_id,
                started_at=started, finished_at=finished, duration_sec=duration,
                plan=plan, intel=intel,
                nuclei_findings=nuclei_r, all_findings=all_findings,
                chains=chains, ai_analysis=analysis,
                bounty_est={"total_eur": analysis.get("total_bounty_eur", 0),
                            "breakdown": analysis.get("bounty_breakdown", [])[:10]},
                reports=reports, notifications={},
                tool_summary=self.tools.summary(),
                learned=False,
                maestro_alerts=self.maestro.alerts,
                ai_engine_used=self.ai.active_engine(),
                memory_stats=self.ai.memory_stats(),
            )

            # Save to knowledge DB
            self.kb.save_session(
                session_id=self.session_id, target=self.cfg.target,
                mode=self.cfg.mode, platform=self.cfg.platform,
                started_at=started, finished_at=finished,
                total_findings=analysis.get("total_findings", 0),
                bounty_est=analysis.get("total_bounty_eur", 0),
            )

            result.notifications = await self._notify(all_findings, chains,
                                                       analysis.get("total_bounty_eur", 0))
            result.learned = await self._learn(result)

            self._print_summary(result)
            return result

        finally:
            SystemState.RUNNING = False
            maestro_task.cancel()
            try:
                await maestro_task
            except asyncio.CancelledError:
                pass

    def _print_summary(self, r: NexusResult):
        total = r.ai_analysis.get("total_findings", 0)
        crits = len(r.all_findings.get("critical", []))
        highs = len(r.all_findings.get("high", []))
        meds  = len(r.all_findings.get("medium", []))
        bounty= r.bounty_est.get("total_eur", 0)
        enc   = "🔐 AES-256" if self.kb.encryption_enabled else "⚠️ plaintext"
        mem   = r.memory_stats.get("count", 0)

        print("\n" + "═"*70)
        print("\033[92m  ⚡ NEXUS HUNTER v3.0 OMNI — SCAN COMPLETE\033[0m")
        print("═"*70)
        print(f"  🎯 Target:      {r.target}")
        print(f"  ⏱  Duration:    {r.duration_sec:.0f}s")
        print(f"  🔍 Findings:    {total} total  ({crits} critical, {highs} high, {meds} medium)")
        print(f"  ⛓  Chains:      {len(r.chains)} attack paths "
              f"({sum(1 for c in r.chains if c.get('full_chain'))} full)")
        print(f"  💰 Bounty Est:  €{bounty:,}")
        print(f"  🧠 AI Engine:   {r.ai_engine_used} "
              f"({'📚 ' + str(mem) + ' memories' if mem else 'no memory yet'})")
        print(f"  🔐 Storage:     {enc}")
        print(f"  🎼 Maestro:     {self.maestro.status_line().split('|')[0].strip()}")
        print(f"  🔧 Tools run:   {r.tool_summary.get('successful', 0)} ok / "
              f"{r.tool_summary.get('skipped_not_installed', 0)} missing")
        print(f"  📢 Notify:      {', '.join(k for k,v in r.notifications.items() if v) or '—'}")
        print(f"  📄 Reports:     {', '.join(r.reports.keys())}")
        if r.ai_analysis.get("executive_summary"):
            print(f"\n  📋 {r.ai_analysis['executive_summary']}")
        if r.maestro_alerts:
            print(f"\n  ⚠️  Maestro alerts: {', '.join(r.maestro_alerts)}")
        print("═"*70)
        for fmt, path in r.reports.items():
            print(f"  → {fmt.upper()}: {path}")
        print()


# ── CLI ───────────────────────────────────────────────────────────────────────

def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="nexus",
        description="NEXUS HUNTER v3.0 OMNI — AI Bug Bounty System",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  nexus -t https://target.com
  nexus -t https://target.com -m deep --notify
  nexus -t https://target.com -m quick --no-ai
  nexus --monitor targets.txt --platform yeswehack
  nexus --tool-audit
  nexus --platform-status
  nexus --ai-status
""")
    p.add_argument("-t", "--target",   help="Target URL or domain")
    p.add_argument("-m", "--mode",     default="standard",
                   choices=["quick","standard","deep"])
    p.add_argument("-p", "--platform", default="intigriti",
                   choices=["intigriti","yeswehack","hackerone","bugcrowd"])
    p.add_argument("-o", "--output",   help="Output directory for reports")
    p.add_argument("--format",  default="all",
                   choices=["json","html","md","all"], dest="report_format")
    p.add_argument("--no-learn",      action="store_true")
    p.add_argument("--no-ai",         action="store_true")
    p.add_argument("--notify",        action="store_true")
    p.add_argument("--auto-submit",   action="store_true")
    p.add_argument("--monitor",       help="File with targets (one per line)")
    p.add_argument("--workspace",     help="Custom workspace directory")
    p.add_argument("--tool-audit",    action="store_true", help="Check installed tools")
    p.add_argument("--ai-status",     action="store_true", help="Show AI engine status")
    p.add_argument("--platform-status", action="store_true")
    p.add_argument("--scope-check",   metavar="DOMAIN")
    return p


async def main():
    parser = _parser()
    args   = parser.parse_args()
    ws     = Path(args.workspace) if args.workspace else Path.home() / "nexus_workspace"

    if args.tool_audit:
        results = audit_tools()
        ok  = [t for t,v in results.items() if v]
        bad = [t for t,v in results.items() if not v]
        print(f"\n✅ Installed ({len(ok)}): {', '.join(ok)}")
        print(f"❌ Missing  ({len(bad)}): {', '.join(bad)}")
        return

    if args.ai_status:
        ai = OmniAIEngine(str(ws))
        print(f"\n🧠 AI Engine Priority:")
        print(f"  1. Claude  — {'✅ key set' if os.getenv('ANTHROPIC_API_KEY') else '❌ ANTHROPIC_API_KEY not set'}")
        print(f"  2. Groq    — {'✅ key set' if os.getenv('GROQ_API_KEY') else '❌ GROQ_API_KEY not set  (free at console.groq.com)'}")
        print(f"  3. Gemini  — {'✅ key set' if os.getenv('GEMINI_API_KEY') else '❌ GEMINI_API_KEY not set  (free at aistudio.google.com)'}")
        print(f"  4. Ollama  — {'✅ running' if os.getenv('OLLAMA_URL') else '⚠️  set OLLAMA_URL (e.g. http://localhost:11434/api/generate)'}")
        print(f"  5. Rules   — ✅ always available")
        print(f"\n📚 Knowledge distillation: {ai.memory_stats()}")
        return

    if args.platform_status:
        pm = PlatformManager()
        print(pm.status_report())
        return

    if args.scope_check:
        pm     = PlatformManager()
        domain = re.sub(r"https?://","",args.scope_check).split("/")[0]
        scope  = await pm.check_scope(domain)
        if scope:
            print(f"✅ IN SCOPE: {scope.program_name} on {scope.platform}")
            print(f"   Bounty: €{scope.bounty_min:,} – €{scope.bounty_max:,}")
        else:
            print("❌ Not found in configured programs")
        return

    if not args.target and not args.monitor:
        parser.print_help()
        sys.exit(1)

    targets: List[str] = []
    if args.monitor:
        try:
            lines   = Path(args.monitor).read_text(encoding="utf-8").splitlines()
            targets = [l.strip() for l in lines if l.strip() and not l.startswith("#")]
        except FileNotFoundError:
            log.error("Monitor file not found: %s", args.monitor)
            sys.exit(1)
    else:
        targets = [args.target]

    for target in targets:
        cfg = NexusConfig(
            target=target, mode=args.mode, platform=args.platform, workspace=ws,
            enable_ai=not args.no_ai, learn=not args.no_learn,
            notify=args.notify, auto_submit=args.auto_submit,
            report_format=args.report_format,
            output_dir=Path(args.output) if args.output else None,
        )
        hunter = NexusHunter(cfg)
        try:
            await hunter.run()
        except KeyboardInterrupt:
            log.info("Interrupted by user")
            break
        except Exception as exc:
            log.error("Scan failed for %s: %s", target, exc, exc_info=True)
            if len(targets) > 1:
                log.info("Continuing with next target ...")
                continue
            raise


if __name__ == "__main__":
    asyncio.run(main())