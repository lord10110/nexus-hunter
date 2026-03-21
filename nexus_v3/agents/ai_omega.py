"""
agents/ai_omega.py — OMEGA 3-Layer AI Engine v4.0
====================================================
Layer 1: Fast AI (Groq/Gemini) — real-time during scanning
  - Finding classification + false positive filtering
  - CVSS estimation + severity assignment
  - Quick context analysis per-finding
  - Claude Haiku for complex findings (CVSS > 7.0 only)

Layer 2: Strategic AI (Claude Sonnet/Opus) — post-scan
  - Attack chain construction + analysis
  - Professional report writing
  - Executive summary generation
  - Multi-hop chain reasoning (Opus for 3+ hops)

Layer 3: Local AI (Ollama + RAG) — offline fallback
  - Backup analysis when all APIs fail
  - CodeLlama for JS/code analysis
  - Context retrieval from ChromaDB knowledge base

Cost awareness:
  - Layer 1 is free (Groq/Gemini) or cheap (Haiku)
  - Layer 2 is paid — only post-scan, with budget tracking
  - Layer 3 is free (local Ollama)
"""
from __future__ import annotations

import os
import json
import logging
import time
import hashlib
import asyncio
from typing import Dict, Any, Optional, List
from dataclasses import dataclass, field
from pathlib import Path

import aiohttp

from core.maestro import SystemState

log = logging.getLogger("nexus.ai_omega")

# ── ChromaDB or SimpleMemory fallback ────────────────────────────────────────

try:
    import chromadb
    from chromadb.utils import embedding_functions
    CHROMA_AVAILABLE = True
except ImportError:
    CHROMA_AVAILABLE = False
    log.warning("ChromaDB not available — using SimpleMemory fallback")


class SimpleMemory:
    """JSON file backed memory when ChromaDB unavailable."""
    def __init__(self, workspace_path: str):
        self.memory_file = os.path.join(workspace_path, "ai_memory.json")
        self.memory = self._load()

    def _load(self):
        try:
            with open(self.memory_file, 'r', encoding='utf-8') as f:
                return json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            return {}

    def _save(self):
        try:
            with open(self.memory_file, 'w', encoding='utf-8') as f:
                json.dump(self.memory, f, indent=2)
        except Exception as e:
            log.error(f"Memory save failed: {e}")

    def add(self, documents, ids, metadatas=None):
        for i, (doc, id_) in enumerate(zip(documents, ids)):
            self.memory[id_] = {
                "document": doc,
                "metadata": metadatas[i] if metadatas and i < len(metadatas) else {}
            }
        self._save()

    def query(self, query_texts, n_results=1):
        items = list(self.memory.items())
        items.sort(key=lambda x: x[1].get("metadata", {}).get("timestamp", 0), reverse=True)
        return {
            "documents": [[item[1]["document"] for item in items[:n_results]]],
            "ids": [[item[0] for item in items[:n_results]]],
            "metadatas": [[item[1]["metadata"] for item in items[:n_results]]]
        }

    def count(self):
        return len(self.memory)


# ── Cost Tracker ──────────────────────────────────────────────────────────────

@dataclass
class CostTracker:
    """Track AI API costs with daily budget enforcement."""
    daily_budget_usd: float = 10.0
    _costs: Dict[str, float] = field(default_factory=dict)
    _today: str = ""
    _total_today: float = 0.0
    _log_file: Optional[Path] = None

    def __post_init__(self):
        self._today = time.strftime("%Y-%m-%d")

    def set_log_file(self, path: Path):
        self._log_file = path

    def can_spend(self, estimated_usd: float) -> bool:
        today = time.strftime("%Y-%m-%d")
        if today != self._today:
            self._today = today
            self._total_today = 0.0
        return (self._total_today + estimated_usd) <= self.daily_budget_usd

    def record(self, model: str, tokens_in: int, tokens_out: int):
        """Record usage and estimate cost."""
        # Approximate pricing (USD per 1M tokens)
        pricing = {
            "claude-haiku-4-5-20251001":     {"in": 1.00, "out": 5.00},
            "claude-sonnet-4-20250514":      {"in": 3.00, "out": 15.00},
            "claude-opus-4-20250514":        {"in": 15.00, "out": 75.00},
            "llama-3.3-70b-versatile":       {"in": 0.00, "out": 0.00},  # free
            "gemini-2.0-flash":              {"in": 0.00, "out": 0.00},  # free tier
        }
        rates = pricing.get(model, {"in": 0.0, "out": 0.0})
        cost = (tokens_in * rates["in"] / 1_000_000) + (tokens_out * rates["out"] / 1_000_000)

        today = time.strftime("%Y-%m-%d")
        if today != self._today:
            self._today = today
            self._total_today = 0.0
        self._total_today += cost
        self._costs[model] = self._costs.get(model, 0.0) + cost

        if self._log_file:
            try:
                with open(self._log_file, 'a', encoding='utf-8') as f:
                    f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} | {model} | "
                            f"in={tokens_in} out={tokens_out} | ${cost:.6f} | "
                            f"daily=${self._total_today:.4f}\n")
            except Exception:
                pass

    def summary(self) -> Dict:
        return {
            "daily_spent_usd": round(self._total_today, 4),
            "daily_budget_usd": self.daily_budget_usd,
            "remaining_usd": round(self.daily_budget_usd - self._total_today, 4),
            "by_model": {k: round(v, 6) for k, v in self._costs.items()},
        }


# ── Main OMEGA AI Engine ─────────────────────────────────────────────────────

class OmegaAIEngine:
    """
    3-Layer AI Engine:
      Layer 1 — Fast (Groq → Gemini → Haiku) — used DURING scanning
      Layer 2 — Strategic (Sonnet → Opus) — used POST-scan for chains & reports
      Layer 3 — Local (Ollama + RAG) — offline fallback
    """

    def __init__(self, workspace_path: str, daily_budget: float = 10.0):
        self.workspace = workspace_path

        # API Keys
        self.groq_key    = os.getenv("GROQ_API_KEY")
        self.gemini_key  = os.getenv("GEMINI_API_KEY")
        self.claude_key  = os.getenv("ANTHROPIC_API_KEY")
        self.ollama_url  = os.getenv("OLLAMA_URL", "http://localhost:11434/api/generate")
        self.ollama_code = os.getenv("OLLAMA_CODE_MODEL", "codellama")
        self.ollama_model = os.getenv("OLLAMA_MODEL", "llama3")

        # Cost control
        self.cost = CostTracker(daily_budget_usd=daily_budget)
        cost_dir = Path(workspace_path)
        cost_dir.mkdir(parents=True, exist_ok=True)
        self.cost.set_log_file(cost_dir / "cost.log")

        # Memory / RAG
        if CHROMA_AVAILABLE:
            try:
                self.chroma = chromadb.PersistentClient(path=f"{workspace_path}/ai_memory")
                self.ef = embedding_functions.SentenceTransformerEmbeddingFunction(
                    model_name="all-MiniLM-L6-v2"
                )
                self.memory = self.chroma.get_or_create_collection(
                    name="nexus_omega_wisdom", embedding_function=self.ef
                )
                log.info("[AI-OMEGA] ChromaDB memory initialized")
            except Exception as e:
                log.warning(f"[AI-OMEGA] ChromaDB failed: {e} — using SimpleMemory")
                self.memory = SimpleMemory(workspace_path)
        else:
            self.memory = SimpleMemory(workspace_path)

        # Engine state
        self._active_layer = "heuristics"
        self._layer1_calls = 0
        self._layer2_calls = 0
        self._layer3_calls = 0

    # ── Public API ────────────────────────────────────────────────────────────

    def active_engine(self) -> str:
        """Current best available engine name."""
        if not SystemState.AI_ENABLED:
            return "heuristics"
        if self.claude_key:
            return "omega_3layer"
        if self.groq_key or self.gemini_key:
            return "omega_fast+local"
        return "omega_local"

    def memory_stats(self) -> Dict[str, int]:
        try:
            return {"count": self.memory.count()}
        except Exception:
            return {"count": 0}

    def cost_summary(self) -> Dict:
        return self.cost.summary()

    # ── Layer 1: Fast AI (during scanning) ────────────────────────────────────

    async def layer1_classify(self, finding: dict, finding_type: str = "") -> Dict[str, Any]:
        """
        Layer 1: Fast classification during scanning.
        Groq (free) → Gemini (free) → Haiku (cheap, CVSS>7 only) → heuristics
        """
        if not SystemState.AI_ENABLED:
            return self._heuristic_classify(finding)

        # Normalize input
        if isinstance(finding, str):
            try:
                finding = json.loads(finding)
            except (json.JSONDecodeError, TypeError):
                finding = {"raw_data": finding, "type": finding_type}

        prompt = self._build_classify_prompt(finding, finding_type)

        # Try Groq first (free, fast)
        if self.groq_key:
            try:
                result = await self._call_groq(prompt, max_tokens=300)
                self._layer1_calls += 1
                self._distill(finding, result, "groq_l1")
                return {"source": "groq", "layer": 1, "analysis": result}
            except Exception as e:
                log.debug(f"[L1] Groq failed: {e}")

        # Gemini fallback (free)
        if self.gemini_key:
            try:
                result = await self._call_gemini(prompt, max_tokens=300)
                self._layer1_calls += 1
                self._distill(finding, result, "gemini_l1")
                return {"source": "gemini", "layer": 1, "analysis": result}
            except Exception as e:
                log.debug(f"[L1] Gemini failed: {e}")

        # Haiku for high-severity only (cheap)
        severity = finding.get("severity", "info").lower()
        cvss = finding.get("cvss", 0)
        if self.claude_key and (severity in ("critical", "high") or cvss > 7.0):
            if self.cost.can_spend(0.002):  # ~2000 tokens estimate
                try:
                    result = await self._call_claude(
                        prompt, model="claude-haiku-4-5-20251001", max_tokens=300
                    )
                    self._layer1_calls += 1
                    self._distill(finding, result, "haiku_l1")
                    return {"source": "haiku", "layer": 1, "analysis": result}
                except Exception as e:
                    log.debug(f"[L1] Haiku failed: {e}")

        # Heuristic fallback
        return self._heuristic_classify(finding)

    async def layer1_cvss_estimate(self, finding: dict) -> Dict[str, Any]:
        """Fast CVSS estimation using Gemini/Groq."""
        prompt = self._build_cvss_prompt(finding)

        if self.gemini_key:
            try:
                result = await self._call_gemini(prompt, max_tokens=150)
                return {"source": "gemini", "cvss_analysis": result}
            except Exception:
                pass

        if self.groq_key:
            try:
                result = await self._call_groq(prompt, max_tokens=150)
                return {"source": "groq", "cvss_analysis": result}
            except Exception:
                pass

        return {"source": "heuristics", "cvss_analysis": "CVSS estimation unavailable"}

    # ── Layer 2: Strategic AI (post-scan) ─────────────────────────────────────

    async def layer2_build_chains(self, all_findings: Dict[str, List],
                                   chains: List[dict]) -> Dict[str, Any]:
        """
        Layer 2: Build and analyze attack chains using Claude Sonnet.
        For 3+ hop chains, escalate to Opus.
        """
        if not self.claude_key or not SystemState.AI_ENABLED:
            return {"source": "heuristics", "chain_analysis": "No strategic AI available"}

        prompt = self._build_chain_prompt(all_findings, chains)
        est_cost = 0.01  # ~3k tokens estimate

        if not self.cost.can_spend(est_cost):
            log.warning("[L2] Daily budget exceeded — skipping chain analysis")
            return {"source": "budget_exceeded", "chain_analysis": "Budget limit reached"}

        # Check for complex multi-hop chains
        complex_chains = [c for c in chains if c.get("hops", 0) >= 3 or c.get("full_chain")]

        try:
            if complex_chains and self.cost.can_spend(0.05):
                # Use Opus for complex chains
                result = await self._call_claude(
                    prompt, model="claude-opus-4-20250514", max_tokens=1000
                )
                self._layer2_calls += 1
                return {"source": "opus", "layer": 2, "chain_analysis": result,
                        "complex_chains": len(complex_chains)}
            else:
                # Sonnet for standard chains
                result = await self._call_claude(
                    prompt, model="claude-sonnet-4-20250514", max_tokens=800
                )
                self._layer2_calls += 1
                return {"source": "sonnet", "layer": 2, "chain_analysis": result}
        except Exception as e:
            log.warning(f"[L2] Claude chain analysis failed: {e}")
            return {"source": "failed", "chain_analysis": str(e)}

    async def layer2_write_report(self, all_findings: Dict[str, List],
                                   chains: List[dict], target: str,
                                   platform: str = "intigriti") -> Dict[str, Any]:
        """
        Layer 2: Professional report writing using Claude Sonnet.
        Returns platform-ready executive summary + per-finding writeups.
        """
        if not self.claude_key or not SystemState.AI_ENABLED:
            return self._heuristic_report(all_findings, chains, target)

        prompt = self._build_report_prompt(all_findings, chains, target, platform)
        est_cost = 0.02

        if not self.cost.can_spend(est_cost):
            log.warning("[L2] Budget exceeded — using heuristic report")
            return self._heuristic_report(all_findings, chains, target)

        try:
            result = await self._call_claude(
                prompt, model="claude-sonnet-4-20250514", max_tokens=1500
            )
            self._layer2_calls += 1
            return {"source": "sonnet", "layer": 2, "report": result}
        except Exception as e:
            log.warning(f"[L2] Report generation failed: {e}")
            return self._heuristic_report(all_findings, chains, target)

    async def layer2_executive_summary(self, all_findings: Dict[str, List],
                                        chains: List, target: str) -> str:
        """Layer 2: Executive summary generation."""
        summary_data = {
            "target": target,
            "total_findings": sum(len(v) for v in all_findings.values()),
            "critical_count": len(all_findings.get("critical", [])),
            "high_count": len(all_findings.get("high", [])),
            "medium_count": len(all_findings.get("medium", [])),
            "chains_count": len(chains),
            "top_chains": [c.get("name", "") for c in chains[:3]] if chains else [],
        }

        prompt = (
            f"Write a concise executive summary for a bug bounty scan.\n"
            f"Target: {target}\n"
            f"Stats: {json.dumps(summary_data, default=str)}\n"
            f"Keep it under 200 words. Professional tone for bug bounty platform."
        )

        # Try Layer 2 first
        if self.claude_key and self.cost.can_spend(0.005):
            try:
                result = await self._call_claude(
                    prompt, model="claude-sonnet-4-20250514", max_tokens=400
                )
                return result
            except Exception:
                pass

        # Fallback to Layer 1
        if self.groq_key:
            try:
                return await self._call_groq(prompt, max_tokens=400)
            except Exception:
                pass

        # Heuristic fallback
        return (
            f"Scan of {target}: {summary_data['total_findings']} findings "
            f"({summary_data['critical_count']} critical, "
            f"{summary_data['high_count']} high). "
            f"{summary_data['chains_count']} attack chains identified."
        )

    # ── Layer 3: Local AI (offline) ───────────────────────────────────────────

    async def layer3_analyze(self, finding: dict, finding_type: str = "") -> Dict[str, Any]:
        """
        Layer 3: Local Ollama analysis with RAG context.
        Used as final fallback when all APIs fail.
        """
        context = self._retrieve_context(finding)
        prompt = self._build_classify_prompt(finding, finding_type, context)

        try:
            result = await self._call_ollama(prompt, model=self.ollama_model)
            self._layer3_calls += 1
            return {"source": "ollama", "layer": 3, "analysis": result,
                    "context_used": bool(context)}
        except Exception as e:
            log.warning(f"[L3] Ollama failed: {e}")
            return self._heuristic_classify(finding)

    async def layer3_code_analysis(self, code: str, context: str = "") -> Dict[str, Any]:
        """
        Layer 3: CodeLlama for JS/code vulnerability analysis.
        Used during Phase 8 (JS secret scanning).
        """
        prompt = (
            f"Analyze this code snippet for security vulnerabilities:\n"
            f"```\n{code[:2000]}\n```\n"
            f"Focus on: hardcoded secrets, injection points, auth flaws, data exposure.\n"
            f"Respond concisely (max 200 words)."
        )
        if context:
            prompt += f"\nContext from past analysis:\n{context}\n"

        try:
            result = await self._call_ollama(prompt, model=self.ollama_code)
            return {"source": "codellama", "layer": 3, "analysis": result}
        except Exception as e:
            return {"source": "failed", "analysis": f"Code analysis unavailable: {e}"}

    # ── Unified analyze() — backwards compatible ──────────────────────────────

    async def analyze(self, finding_data, finding_type: str = "") -> Dict[str, Any]:
        """
        Backwards-compatible analyze() — routes through layers.
        Layer 1 → Layer 3 fallback during scanning.
        """
        if isinstance(finding_data, str):
            try:
                finding_data = json.loads(finding_data)
            except (json.JSONDecodeError, TypeError):
                finding_data = {"raw_data": finding_data, "type": finding_type}

        # Try Layer 1 (fast)
        result = await self.layer1_classify(finding_data, finding_type)
        if result.get("source") != "heuristics":
            return result

        # Fall through to Layer 3 (local)
        return await self.layer3_analyze(finding_data, finding_type)

    async def executive_summary(self, all_findings, chains, target) -> str:
        """Backwards-compatible executive_summary()."""
        return await self.layer2_executive_summary(all_findings, chains, target)

    # ── API Callers ───────────────────────────────────────────────────────────

    async def _call_groq(self, prompt: str, max_tokens: int = 500) -> str:
        headers = {
            "Authorization": f"Bearer {self.groq_key}",
            "Content-Type": "application/json"
        }
        payload = {
            "model": "llama-3.3-70b-versatile",
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0.3,
            "max_tokens": max_tokens
        }
        async with aiohttp.ClientSession() as session:
            async with session.post(
                "https://api.groq.com/openai/v1/chat/completions",
                headers=headers, json=payload,
                timeout=aiohttp.ClientTimeout(total=15)
            ) as resp:
                if resp.status != 200:
                    raise Exception(f"Groq {resp.status}: {await resp.text()}")
                data = await resp.json()
                text = data["choices"][0]["message"]["content"]
                self.cost.record("llama-3.3-70b-versatile",
                                len(prompt) // 4, len(text) // 4)
                return text

    async def _call_gemini(self, prompt: str, max_tokens: int = 500) -> str:
        url = (f"https://generativelanguage.googleapis.com/v1beta/models/"
               f"gemini-2.0-flash:generateContent?key={self.gemini_key}")
        payload = {"contents": [{"parts": [{"text": prompt}]}]}
        async with aiohttp.ClientSession() as session:
            async with session.post(
                url, json=payload,
                timeout=aiohttp.ClientTimeout(total=15)
            ) as resp:
                if resp.status != 200:
                    raise Exception(f"Gemini {resp.status}: {await resp.text()}")
                data = await resp.json()
                text = data["candidates"][0]["content"]["parts"][0]["text"]
                self.cost.record("gemini-2.0-flash",
                                len(prompt) // 4, len(text) // 4)
                return text

    async def _call_claude(self, prompt: str,
                           model: str = "claude-haiku-4-5-20251001",
                           max_tokens: int = 500) -> str:
        headers = {
            "x-api-key": self.claude_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json"
        }
        payload = {
            "model": model,
            "max_tokens": max_tokens,
            "messages": [{"role": "user", "content": prompt}]
        }
        async with aiohttp.ClientSession() as session:
            async with session.post(
                "https://api.anthropic.com/v1/messages",
                headers=headers, json=payload,
                timeout=aiohttp.ClientTimeout(total=30)
            ) as resp:
                if resp.status != 200:
                    raise Exception(f"Claude {resp.status}: {await resp.text()}")
                data = await resp.json()
                text = data["content"][0]["text"]
                usage = data.get("usage", {})
                self.cost.record(
                    model,
                    usage.get("input_tokens", len(prompt) // 4),
                    usage.get("output_tokens", len(text) // 4)
                )
                return text

    async def _call_ollama(self, prompt: str,
                           model: str = "llama3") -> str:
        payload = {
            "model": model,
            "prompt": prompt,
            "stream": False,
            "options": {"temperature": 0.2, "num_predict": 500}
        }
        async with aiohttp.ClientSession() as session:
            async with session.post(
                self.ollama_url, json=payload,
                timeout=aiohttp.ClientTimeout(total=60)
            ) as resp:
                if resp.status != 200:
                    raise Exception(f"Ollama {resp.status}: {await resp.text()}")
                data = await resp.json()
                return data.get("response", "")

    # ── Knowledge Distillation ────────────────────────────────────────────────

    def _distill(self, finding: Dict, analysis: str, source: str) -> None:
        try:
            doc = json.dumps({
                "finding": finding,
                "analysis": analysis,
                "source": source,
                "timestamp": time.time()
            }, default=str)
            doc_id = hashlib.md5(
                json.dumps(finding, sort_keys=True, default=str).encode()
            ).hexdigest()
            self.memory.add(
                documents=[doc], ids=[doc_id],
                metadatas=[{"source": source, "timestamp": time.time()}]
            )
        except Exception as e:
            log.debug(f"Distill failed: {e}")

    def _retrieve_context(self, finding: Dict, n_results: int = 2) -> str:
        try:
            query = json.dumps(finding, default=str)[:500]
            results = self.memory.query(query_texts=[query], n_results=n_results)
            if results['documents'] and results['documents'][0]:
                return "\n---\n".join(results['documents'][0])
        except Exception:
            pass
        return ""

    # ── Prompt Builders ───────────────────────────────────────────────────────

    def _build_classify_prompt(self, finding: dict, ftype: str,
                                context: str = "") -> str:
        finding_str = json.dumps(finding, indent=2, default=str)[:1500]
        prompt = (
            f"You are a bug bounty security expert. Classify this finding:\n"
            f"Type: {ftype or finding.get('type', 'unknown')}\n"
            f"URL: {finding.get('url', 'N/A')}\n"
            f"Severity: {finding.get('severity', 'unknown')}\n\n"
            f"Details:\n{finding_str}\n\n"
            f"Provide:\n"
            f"1. Is this a real vulnerability or false positive?\n"
            f"2. Estimated CVSS score\n"
            f"3. One-line impact description\n"
            f"4. Recommended next step\n"
            f"Keep under 150 words."
        )
        if context:
            prompt += f"\n\nRelevant past analysis:\n{context[:500]}\n"
        return prompt

    def _build_cvss_prompt(self, finding: dict) -> str:
        return (
            f"Estimate CVSS 3.1 score for this vulnerability:\n"
            f"Type: {finding.get('type', 'unknown')}\n"
            f"URL: {finding.get('url', 'N/A')}\n"
            f"Evidence: {str(finding.get('evidence', ''))[:200]}\n\n"
            f"Return ONLY: CVSS score (0.0-10.0) and vector string.\n"
            f"Example: 7.5 AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
        )

    def _build_chain_prompt(self, all_findings: Dict[str, List],
                            chains: List[dict]) -> str:
        summary = {
            "total": sum(len(v) for v in all_findings.values()),
            "critical": len(all_findings.get("critical", [])),
            "high": len(all_findings.get("high", [])),
            "chains": len(chains),
        }
        chain_details = json.dumps(chains[:5], default=str)[:2000]
        top_findings = []
        for sev in ("critical", "high"):
            for f in all_findings.get(sev, [])[:3]:
                top_findings.append({
                    "type": f.get("type"), "url": f.get("url", "")[:80],
                    "severity": sev
                })

        return (
            f"Analyze these attack chains from a bug bounty scan:\n\n"
            f"Summary: {json.dumps(summary)}\n"
            f"Top findings: {json.dumps(top_findings, default=str)}\n"
            f"Chains: {chain_details}\n\n"
            f"For each chain:\n"
            f"1. Explain the attack path step by step\n"
            f"2. Rate the overall impact\n"
            f"3. Suggest PoC approach\n"
            f"4. Estimate combined bounty value\n"
            f"Keep under 500 words. Be specific and actionable."
        )

    def _build_report_prompt(self, all_findings: Dict[str, List],
                              chains: List[dict], target: str,
                              platform: str) -> str:
        findings_summary = []
        for sev in ("critical", "high", "medium"):
            for f in all_findings.get(sev, [])[:3]:
                findings_summary.append({
                    "type": f.get("type"), "url": f.get("url", "")[:80],
                    "severity": sev, "evidence": str(f.get("evidence", ""))[:100]
                })

        return (
            f"Write a professional bug bounty report for {platform} platform.\n"
            f"Target: {target}\n"
            f"Findings: {json.dumps(findings_summary, default=str)}\n"
            f"Chains: {len(chains)} attack paths found\n\n"
            f"Format per finding:\n"
            f"## [Severity] Title\n"
            f"**Impact:** ...\n"
            f"**Steps to Reproduce:** 1. 2. 3.\n"
            f"**Evidence:** ...\n"
            f"**CVSS:** ...\n"
            f"**Fix:** ...\n\n"
            f"Keep professional. Max 800 words total."
        )

    # ── Heuristic Fallbacks ───────────────────────────────────────────────────

    def _heuristic_classify(self, finding: dict) -> Dict[str, Any]:
        ftype = finding.get("type", "unknown")
        severity = finding.get("severity", "info")
        return {
            "source": "heuristics",
            "layer": 0,
            "analysis": f"{ftype} ({severity}) — heuristic classification, no AI available.",
            "is_fp": False,
        }

    def _heuristic_report(self, all_findings, chains, target) -> Dict[str, Any]:
        total = sum(len(v) for v in all_findings.values())
        return {
            "source": "heuristics",
            "report": (
                f"Scan of {target}: {total} findings, "
                f"{len(chains)} attack chains. "
                f"AI report generation unavailable."
            )
        }

    # ── Stats ─────────────────────────────────────────────────────────────────

    def stats(self) -> Dict:
        return {
            "layer1_calls": self._layer1_calls,
            "layer2_calls": self._layer2_calls,
            "layer3_calls": self._layer3_calls,
            "memory_count": self.memory_stats().get("count", 0),
            "cost": self.cost.summary(),
            "active_engine": self.active_engine(),
        }
