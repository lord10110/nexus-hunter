"""
OmniAI Engine – Hierarchical AI with Knowledge Distillation
Supports: Claude (paid), Groq/Gemini (free), Ollama (local) + RAG via ChromaDB
Fallback to simple JSON memory if ChromaDB fails (Windows DLL issue workaround)
"""

import os
import json
import logging
import asyncio
from typing import Dict, Any, Optional, List
import hashlib

import aiohttp

from core.maestro import SystemState

log = logging.getLogger(__name__)

# Try to import chromadb, fallback to simple memory if not available
try:
    import chromadb
    from chromadb.utils import embedding_functions
    CHROMA_AVAILABLE = True
except ImportError as e:
    log.warning(f"ChromaDB import failed: {e}. Falling back to simple memory storage.")
    CHROMA_AVAILABLE = False


class SimpleMemory:
    """Simple in-memory + JSON file storage as fallback when ChromaDB fails."""
    def __init__(self, workspace_path):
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
            log.error(f"Failed to save memory: {e}")
    
    def add(self, documents, ids, metadatas=None):
        for i, (doc, id_) in enumerate(zip(documents, ids)):
            self.memory[id_] = {
                "document": doc,
                "metadata": metadatas[i] if metadatas and i < len(metadatas) else {}
            }
        self._save()
    
    def query(self, query_texts, n_results=1):
        # Simple fallback: return the most recent n_results items
        items = list(self.memory.items())
        items.sort(key=lambda x: x[1].get("metadata", {}).get("timestamp", 0), reverse=True)
        results = {
            "documents": [[item[1]["document"] for item in items[:n_results]]],
            "ids": [[item[0] for item in items[:n_results]]],
            "metadatas": [[item[1]["metadata"] for item in items[:n_results]]]
        }
        return results
    
    def count(self):
        return len(self.memory)


class OmniAIEngine:
    """
    Hierarchical AI engine:
        1. Claude (paid) – if key available
        2. Groq (free) – if key available
        3. Ollama (local) – always, with context from vector memory
    """
    def __init__(self, workspace_path: str):
        self.workspace = workspace_path

        # API Keys from environment
        self.claude_key = os.getenv("ANTHROPIC_API_KEY")
        self.groq_key = os.getenv("GROQ_API_KEY")
        self.gemini_key = os.getenv("GEMINI_API_KEY")   # optional fallback
        self.ollama_url = os.getenv("OLLAMA_URL", "http://localhost:11434/api/generate")

        # Initialize memory (ChromaDB if available, else simple)
        if CHROMA_AVAILABLE:
            try:
                self.chroma_client = chromadb.PersistentClient(path=f"{workspace_path}/ai_memory")
                self.ef = embedding_functions.SentenceTransformerEmbeddingFunction(
                    model_name="all-MiniLM-L6-v2"
                )
                self.memory = self.chroma_client.get_or_create_collection(
                    name="nexus_wisdom",
                    embedding_function=self.ef
                )
                log.info("ChromaDB memory initialized successfully.")
            except Exception as e:
                log.warning(f"ChromaDB init failed: {e}. Falling back to simple memory.")
                self.memory = SimpleMemory(workspace_path)
        else:
            self.memory = SimpleMemory(workspace_path)

        # Track current active engine
        self._active_engine = "heuristics"  # default

    def active_engine(self) -> str:
        """Return name of the engine that will be used (based on availability & resources)."""
        if not SystemState.AI_ENABLED:
            return "heuristics"
        if self.claude_key:
            return "claude"
        if self.groq_key or self.gemini_key:
            return "free_cloud"
        return "ollama"

    async def analyze(self, finding_data, finding_type: str = "") -> Dict[str, Any]:
        """
        Main entry point: analyze a finding using the best available AI.
        Accepts both dict and pre-serialized string inputs.
        Returns a dict with source, analysis text, and optionally extra metadata.
        """
        # Normalize input: ensure finding_data is always a dict
        if isinstance(finding_data, str):
            try:
                finding_data = json.loads(finding_data)
            except (json.JSONDecodeError, TypeError):
                finding_data = {"raw_data": finding_data, "type": finding_type}

        if not SystemState.AI_ENABLED:
            log.debug("AI disabled by Maestro, skipping analysis")
            return {
                "source": "heuristics",
                "analysis": "Analysis bypassed due to resource constraints."
            }

        # 1. Claude (paid)
        if self.claude_key:
            try:
                log.debug("Attempting Claude analysis...")
                analysis_text = await self._call_claude(finding_data, finding_type)
                # Distill knowledge for future local use
                self._distill(finding_data, analysis_text, source="claude")
                self._active_engine = "claude"
                return {
                    "source": "claude",
                    "analysis": analysis_text,
                    "distilled": True
                }
            except Exception as e:
                log.warning(f"Claude failed: {e}, falling back...")

        # 2. Free cloud (Groq / Gemini)
        if self.groq_key or self.gemini_key:
            try:
                log.debug("Attempting free cloud analysis...")
                analysis_text = await self._call_free_cloud(finding_data, finding_type)
                self._distill(finding_data, analysis_text, source="free_cloud")
                self._active_engine = "free_cloud"
                return {
                    "source": "free_cloud",
                    "analysis": analysis_text,
                    "distilled": True
                }
            except Exception as e:
                log.warning(f"Free cloud failed: {e}, falling back to local...")

        # 3. Local Ollama with RAG
        log.debug("Using local Ollama with RAG...")
        context = self._retrieve_context(finding_data)
        analysis_text = await self._call_ollama(finding_data, finding_type, context)
        self._active_engine = "ollama"
        return {
            "source": "ollama",
            "analysis": analysis_text,
            "context_used": bool(context)
        }

    # ------------------------------------------------------------------
    # Knowledge distillation
    # ------------------------------------------------------------------
    def _distill(self, finding: Dict[str, Any], analysis: str, source: str) -> None:
        """Store the analysis in memory for future retrieval."""
        try:
            import time as _time
            doc = json.dumps({
                "finding": finding,
                "analysis": analysis,
                "source": source,
                "timestamp": _time.time()
            }, default=str)
            doc_id = hashlib.md5(json.dumps(finding, sort_keys=True, default=str).encode()).hexdigest()
            self.memory.add(
                documents=[doc],
                ids=[doc_id],
                metadatas=[{"source": source}]
            )
            log.debug(f"Distilled knowledge from {source}, id={doc_id[:8]}")
        except Exception as e:
            log.error(f"Failed to distill knowledge: {e}")

    def _retrieve_context(self, finding: Dict[str, Any], n_results: int = 1) -> str:
        """Retrieve similar past analyses from memory."""
        try:
            query_text = json.dumps(finding, default=str)
            results = self.memory.query(query_texts=[query_text], n_results=n_results)
            if results['documents'] and results['documents'][0]:
                return results['documents'][0][0]
        except Exception as e:
            log.debug(f"Context retrieval failed: {e}")
        return ""

    def memory_stats(self) -> Dict[str, int]:
        """Return statistics about the vector memory."""
        try:
            count = self.memory.count()
            return {"count": count}
        except Exception:
            return {"count": 0}

    # ------------------------------------------------------------------
    # Cloud API callers (async)
    # ------------------------------------------------------------------
    async def _call_claude(self, finding: Dict[str, Any], ftype: str) -> str:
        """Call Anthropic Claude API."""
        prompt = self._build_prompt(finding, ftype)
        headers = {
            "x-api-key": self.claude_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json"
        }
        payload = {
            "model": "claude-haiku-4-5-20251001",  # ✅ updated to latest
            "max_tokens": 500,
            "messages": [{"role": "user", "content": prompt}]
        }
        async with aiohttp.ClientSession() as session:
            async with session.post(
                "https://api.anthropic.com/v1/messages",
                headers=headers,
                json=payload,
                timeout=aiohttp.ClientTimeout(total=30)
            ) as resp:
                if resp.status != 200:
                    text = await resp.text()
                    raise Exception(f"Claude API error {resp.status}: {text}")
                data = await resp.json()
                return data["content"][0]["text"]

    async def _call_free_cloud(self, finding: Dict[str, Any], ftype: str) -> str:
        """Try Groq first, then Gemini as fallback."""
        if self.groq_key:
            try:
                return await self._call_groq(finding, ftype)
            except Exception as e:
                log.warning(f"Groq failed: {e}, trying Gemini...")
                if self.gemini_key:
                    return await self._call_gemini(finding, ftype)
                raise
        elif self.gemini_key:
            return await self._call_gemini(finding, ftype)
        else:
            raise Exception("No free cloud keys available")

    async def _call_groq(self, finding: Dict[str, Any], ftype: str) -> str:
        """Call Groq API (free tier)."""
        prompt = self._build_prompt(finding, ftype)
        headers = {
            "Authorization": f"Bearer {self.groq_key}",
            "Content-Type": "application/json"
        }
        payload = {
            "model": "llama-3.3-70b-versatile",  # ✅ updated — llama3-8b-8192 decommissioned
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0.3,
            "max_tokens": 500
        }
        async with aiohttp.ClientSession() as session:
            async with session.post(
                "https://api.groq.com/openai/v1/chat/completions",
                headers=headers,
                json=payload,
                timeout=30
            ) as resp:
                if resp.status != 200:
                    text = await resp.text()
                    raise Exception(f"Groq API error {resp.status}: {text}")
                data = await resp.json()
                return data["choices"][0]["message"]["content"]

    async def _call_gemini(self, finding: Dict[str, Any], ftype: str) -> str:
        """Call Google Gemini API (free tier)."""
        prompt = self._build_prompt(finding, ftype)
        # ✅ updated — gemini-1.5-flash replaced with gemini-2.0-flash
        url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key={self.gemini_key}"
        payload = {
            "contents": [{"parts": [{"text": prompt}]}]
        }
        async with aiohttp.ClientSession() as session:
            async with session.post(url, json=payload, timeout=30) as resp:
                if resp.status != 200:
                    text = await resp.text()
                    raise Exception(f"Gemini API error {resp.status}: {text}")
                data = await resp.json()
                return data["candidates"][0]["content"]["parts"][0]["text"]

    async def _call_ollama(self, finding: Dict[str, Any], ftype: str, context: str = "") -> str:
        """Call local Ollama with optional context."""
        prompt = self._build_prompt(finding, ftype, context)
        payload = {
            "model": os.getenv("OLLAMA_MODEL", "llama3"),
            "prompt": prompt,
            "stream": False,
            "options": {
                "temperature": 0.2,
                "num_predict": 500
            }
        }
        async with aiohttp.ClientSession() as session:
            async with session.post(self.ollama_url, json=payload, timeout=60) as resp:
                if resp.status != 200:
                    text = await resp.text()
                    raise Exception(f"Ollama error {resp.status}: {text}")
                data = await resp.json()
                return data.get("response", "")

    # ------------------------------------------------------------------
    # Prompt builder
    # ------------------------------------------------------------------
    def _build_prompt(self, finding: Dict[str, Any], ftype: str, context: str = "") -> str:
        """Construct a prompt for AI analysis."""
        finding_str = json.dumps(finding, indent=2, default=str)
        base = f"""You are a security expert analyzing a potential vulnerability.
Type: {ftype or finding.get('type', 'unknown')}
Target: {finding.get('url', 'N/A')}
Severity: {finding.get('severity', 'unknown')}

Finding details:
{finding_str}

"""
        if context:
            base += f"\nRelevant past analysis:\n{context}\n"

        base += """
Provide a concise analysis covering:
- What this finding means
- Potential impact (CVSS-like)
- Recommended next steps for validation
- If it's likely a false positive or real issue
Keep it under 300 words.
"""
        return base

    # ------------------------------------------------------------------
    # Executive summary for multiple findings
    # ------------------------------------------------------------------
    async def executive_summary(self, all_findings: Dict[str, List], chains: List, target: str) -> str:
        """Generate an executive summary of the entire scan."""
        if not SystemState.AI_ENABLED:
            return "AI summary disabled due to resource constraints."

        summary_data = {
            "target": target,
            "total_findings": sum(len(v) for v in all_findings.values()),
            "critical_count": len(all_findings.get("critical", [])),
            "high_count": len(all_findings.get("high", [])),
            "medium_count": len(all_findings.get("medium", [])),
            "low_count": len(all_findings.get("low", [])),
            "info_count": len(all_findings.get("info", [])),
            "chains_count": len(chains),
            "top_chains": [c.get("name", "") for c in chains[:3]] if chains else [],
            "top_criticals": [
                f.get("type", "unknown") for f in all_findings.get("critical", [])[:3]
            ],
            "top_highs": [
                f.get("type", "unknown") for f in all_findings.get("high", [])[:3]
            ],
        }
        try:
            if self.active_engine() != "heuristics":
                # Pass actual scan statistics as the finding data
                res = await self.analyze(summary_data, "executive_summary")
                return res.get("analysis", "Summary generation failed.")
        except Exception as e:
            log.warning(f"AI summary failed: {e}")
        return (
            f"Scan of {target} completed with {summary_data['total_findings']} findings: "
            f"{summary_data['critical_count']} critical, "
            f"{summary_data['high_count']} high, "
            f"{summary_data['medium_count']} medium severity. "
            f"{summary_data['chains_count']} potential attack chains identified."
        )