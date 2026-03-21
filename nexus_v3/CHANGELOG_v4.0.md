# NEXUS HUNTER v4.0 OMEGA — Changelog

## New Features

### 🔬 Shuvon Scanner Suite (`scanners/shuvon_scanners.py`)
Inspired by shuvonsec/claude-bug-bounty methodology:
- **IDORScanner** — Object-level + field-level IDOR detection
  - Finds numeric/UUID IDs in URL paths and query parameters
  - Sends modified requests and compares responses
  - Non-destructive (read-only detection)
- **OAuthTester** — OAuth/OIDC misconfiguration testing
  - Missing state parameter (CSRF risk)
  - Open redirect in redirect_uri
  - Insecure implicit flow (response_type=token)
- **RaceConditionTester** — Concurrent request race detection
  - Sends N concurrent GET requests to transaction endpoints
  - Detects response variation indicating race conditions
  - Non-destructive (no writes/state changes)
- **GraphQLMutationScanner** — GraphQL security testing
  - Full introspection disclosure
  - Field suggestion information leak
  - Unlimited batch query abuse
  - Missing query depth limits
- **AIProbe** — AI/LLM feature injection testing
  - System prompt leakage detection
  - Prompt injection indicator detection
- **ShuvonScannerSuite** — Orchestrates all scanners with resource awareness

### 🧠 3-Layer AI Engine (`agents/ai_omega.py`)
Replaces single-tier AI with purpose-built layers:
- **Layer 1 (Fast — during scanning)**:
  - Groq (Llama 3.3-70B) — free, fast classification + FP filtering
  - Gemini 2.0 Flash — free, CVSS estimation
  - Claude Haiku — cheap, only for CVSS > 7.0 findings
- **Layer 2 (Strategic — post-scan)**:
  - Claude Sonnet — attack chain construction + report writing
  - Claude Opus — complex multi-hop chain analysis (3+ hops only)
- **Layer 3 (Local — offline fallback)**:
  - Ollama + Llama 3 — backup analysis when APIs fail
  - Ollama + CodeLlama — JS/code vulnerability analysis
- **CostTracker** — per-call cost tracking with daily budget enforcement
- Knowledge distillation across all layers

### 🤖 ClawTeam Integration (`integrations/clawteam.py`)
Distributed agent orchestration:
- **Free agents** (nanobot + Llama3): recon, nuclei, port scanning
- **Paid agents** (Claude Code): chain analysis, report writing
- **Cost control**: daily cap ($10 default), approval required for paid agents
- All costs logged to `clawteam_cost.log`
- Graceful fallback when ClawTeam CLI not installed

### 🛡️ Dual Validator (`core/validator_omega.py`)
Two-stage validation pipeline:
- **Stage 1**: FindingValidator (from v3.1) — per-type re-testing
- **Stage 2**: 4-Gate Validator (new):
  - Gate 1: Scope validation (URL in authorized scope?)
  - Gate 2: Duplicate check (already reported to KB?)
  - Gate 3: AI false-positive filter (Layer 1 quick check)
  - Gate 4: Evidence quality check (sufficient proof?)

## Architecture Changes

### Pipeline Phases (16 total)
```
Phase 0:  Maestro starts
Phase 1:  Scope check (platform API)
Phase 2:  AI Planning
Phase 3:  OSINT Research
Phase 4:  Subdomain enumeration (+ ClawTeam recon)
Phase 5:  HTTP probe
Phase 6:  URL discovery
Phase 7:  Nuclei scan (+ Layer 1 AI per-finding)
Phase 8:  JS secrets (+ CodeLlama analysis)
Phase 9:  Subdomain takeover
Phase 9b: Shuvon Scanners (IDOR/OAuth/Race/GraphQL/AI) [NEW]
Phase 10: Graph chain engine
Phase 11: 3-Layer AI analysis [UPGRADED]
Phase 12: Dual Validation (re-test + 4-gate) [NEW]
Phase 13: Report generation
Phase 14: Learning (encrypted KB)
Phase 15: Notifications
Phase 16: Auto-submit (if enabled)
```

### New CLI Options
```
--budget FLOAT      Daily AI budget in USD (default: $10)
--enable-clawteam   Enable ClawTeam distributed agents
--no-shuvon         Disable Shuvon scanners
--skip-scanner X    Skip specific scanner (idor/oauth/race/graphql/ai_probe)
```

### New Environment Variables
```
NEXUS_AUTH_TOKEN    Auth token for authenticated IDOR testing
OLLAMA_CODE_MODEL   CodeLlama model name (default: codellama)
```

## Files

### New Files (4)
| File | Module | Purpose |
|------|--------|---------|
| agents/ai_omega.py | agents.ai_omega | 3-Layer AI Engine + CostTracker |
| scanners/shuvon_scanners.py | scanners.shuvon_scanners | 5 scanner classes + orchestrator |
| core/validator_omega.py | core.validator_omega | 4-Gate + Dual Validator |
| integrations/clawteam.py | integrations.clawteam | ClawTeam agent dispatch + cost control |

### Modified Files (1)
| File | Changes |
|------|---------|
| nexus.py | v4.0 OMEGA main controller — new phases, new imports, new CLI args |

### Unchanged Files (15)
All v3.1 files carried forward without modification:
core/maestro.py, core/orchestrator.py, core/notifier.py, core/bounty_intel.py,
core/scan_engine_v2.py, core/stealth.py, core/validator.py,
agents/graph_engine.py, agents/planner.py, agents/researcher.py, agents/reporter.py,
memory/knowledge.py, memory/learner.py,
reports/generator.py, integrations/platforms.py

## Safety Notes
- All Shuvon scanners are **detection-only** (non-destructive)
- IDOR scanner uses GET requests only — no state modification
- Race condition tester uses concurrent GETs — no writes
- AI Probe uses benign test prompts only
- All scanning respects authorized bug bounty scope
- Out-of-scope findings are automatically filtered by Gate 1
- Daily budget enforcement prevents runaway API costs
