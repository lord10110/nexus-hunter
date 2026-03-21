# NEXUS HUNTER v4.0 OMEGA — File Structure

```
nexus.py                    → Main controller + CLI (entry point)
core/
  maestro.py                → core.maestro (MaestroResourceManager, SystemState)
  orchestrator.py           → core.orchestrator (ToolOrchestrator, audit_tools)
  notifier.py               → core.notifier (NotificationEngine)
  bounty_intel.py           → core.bounty_intel (BountyIntel, Platform)
  scan_engine_v2.py         → core.scan_engine_v2 (ScanEngine, WAFEngine, FPFilter, run_cmd)
  stealth.py                → core.stealth (StealthEngine)
  validator.py              → core.validator (FindingValidator) [from v3.1]
  validator_omega.py        → core.validator_omega (FourGateValidator, OmegaDualValidator) [NEW]
agents/
  ai_omega.py               → agents.ai_omega (OmegaAIEngine, CostTracker) [NEW - replaces ai_omni.py]
  graph_engine.py           → agents.graph_engine (GraphChainEngine)
  planner.py                → agents.planner (PlannerAgent)
  researcher.py             → agents.researcher (ResearcherAgent)
  reporter.py               → agents.reporter (ReporterAgent)
memory/
  knowledge.py              → memory.knowledge (KnowledgeBase)
  learner.py                → memory.learner (LearningEngine)
reports/
  generator.py              → reports.generator (ReportGenerator)
integrations/
  platforms.py              → integrations.platforms (PlatformManager)
  clawteam.py               → integrations.clawteam (ClawTeamManager, ClawTeamConfig) [NEW]
scanners/
  shuvon_scanners.py        → scanners.shuvon_scanners (ShuvonScannerSuite, IDORScanner, ...) [NEW]
```

Each folder has an `__init__.py`.
Total: 21 Python files (17 from v3.1 + 4 new)
