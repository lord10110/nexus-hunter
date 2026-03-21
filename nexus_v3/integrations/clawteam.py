"""
integrations/clawteam.py — ClawTeam Integration v4.0 OMEGA
=============================================================
Integrates with ClawTeam for distributed task execution.

Agent Types:
  Free Agents (nanobot + Llama3):
    - Subdomain enumeration
    - Port scanning
    - Nuclei template scanning
    - DNS reconnaissance
    - Technology fingerprinting

  Paid Agents (Claude Code):
    - Attack chain analysis
    - Professional report writing
    - Complex vulnerability analysis
    - Multi-hop chain reasoning

Cost Control:
  - Daily cap (default $10/day)
  - User confirmation before paid agent dispatch
  - All costs logged to cost.log
  - Free agents used whenever possible
  - Paid agents only for tasks requiring advanced reasoning
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Any

log = logging.getLogger("nexus.clawteam")


@dataclass
class AgentTask:
    """Represents a task dispatched to ClawTeam."""
    task_id: str
    agent_type: str       # "free" or "paid"
    agent_name: str       # e.g. "nanobot", "claude_code"
    task_type: str        # e.g. "recon", "nuclei", "chain_analysis"
    target: str
    params: Dict[str, Any] = field(default_factory=dict)
    status: str = "pending"   # pending, running, completed, failed
    result: Any = None
    cost_usd: float = 0.0
    started_at: float = 0.0
    finished_at: float = 0.0
    error: str = ""

    def duration_sec(self) -> float:
        if self.finished_at and self.started_at:
            return round(self.finished_at - self.started_at, 1)
        return 0.0


@dataclass
class ClawTeamConfig:
    """Configuration for ClawTeam integration."""
    enabled: bool = False
    daily_budget_usd: float = 10.0
    auto_paid: bool = False          # If False, ask before using paid agents
    free_agents: List[str] = field(default_factory=lambda: [
        "nanobot", "llama3_recon", "nuclei_bot"
    ])
    paid_agents: List[str] = field(default_factory=lambda: [
        "claude_code_analyst", "claude_code_reporter"
    ])
    team_name: str = "pentest-swarm"
    clawteam_bin: str = "clawteam"   # Path to clawteam CLI


class ClawTeamManager:
    """
    Manages ClawTeam agent dispatch with cost control.
    Falls back gracefully when ClawTeam is not installed.
    """

    def __init__(self, config: ClawTeamConfig = None,
                 workspace: Path = None):
        self.cfg = config or ClawTeamConfig()
        self.workspace = workspace or Path.home() / "nexus_workspace"
        self._tasks: List[AgentTask] = []
        self._daily_spent: float = 0.0
        self._today: str = time.strftime("%Y-%m-%d")
        self._cost_log = self.workspace / "clawteam_cost.log"
        self._available = self._check_availability()

    def _check_availability(self) -> bool:
        """Check if ClawTeam CLI is available."""
        import shutil
        if not self.cfg.enabled:
            return False
        available = shutil.which(self.cfg.clawteam_bin) is not None
        if not available:
            log.info("[CLAWTEAM] CLI not found — using built-in agents only")
        return available

    @property
    def is_available(self) -> bool:
        return self._available and self.cfg.enabled

    # ── Cost Control ──────────────────────────────────────────────────────────

    def _reset_daily_if_needed(self):
        today = time.strftime("%Y-%m-%d")
        if today != self._today:
            self._today = today
            self._daily_spent = 0.0

    def can_spend(self, amount: float) -> bool:
        self._reset_daily_if_needed()
        return (self._daily_spent + amount) <= self.cfg.daily_budget_usd

    def _record_cost(self, task: AgentTask):
        self._reset_daily_if_needed()
        self._daily_spent += task.cost_usd
        try:
            self._cost_log.parent.mkdir(parents=True, exist_ok=True)
            with open(self._cost_log, 'a', encoding='utf-8') as f:
                f.write(
                    f"{time.strftime('%Y-%m-%d %H:%M:%S')} | "
                    f"{task.agent_name} | {task.task_type} | "
                    f"${task.cost_usd:.4f} | "
                    f"daily=${self._daily_spent:.4f}/{self.cfg.daily_budget_usd}\n"
                )
        except Exception:
            pass

    # ── Free Agent Tasks ──────────────────────────────────────────────────────

    async def dispatch_recon(self, domain: str) -> AgentTask:
        """Dispatch subdomain enumeration to free agent."""
        task = AgentTask(
            task_id=f"recon_{int(time.time())}",
            agent_type="free",
            agent_name="nanobot",
            task_type="recon",
            target=domain,
            params={"tools": ["subfinder", "amass", "assetfinder"]},
        )

        if self.is_available:
            return await self._run_clawteam_task(task)
        else:
            # Fallback: run locally
            task.status = "skipped"
            task.result = {"note": "ClawTeam unavailable — using local tools"}
            return task

    async def dispatch_nuclei(self, target: str,
                               mode: str = "standard") -> AgentTask:
        """Dispatch nuclei scanning to free agent."""
        task = AgentTask(
            task_id=f"nuclei_{int(time.time())}",
            agent_type="free",
            agent_name="nuclei_bot",
            task_type="nuclei_scan",
            target=target,
            params={"mode": mode},
        )

        if self.is_available:
            return await self._run_clawteam_task(task)
        else:
            task.status = "skipped"
            return task

    async def dispatch_port_scan(self, host: str) -> AgentTask:
        """Dispatch port scanning to free agent."""
        task = AgentTask(
            task_id=f"ports_{int(time.time())}",
            agent_type="free",
            agent_name="nanobot",
            task_type="port_scan",
            target=host,
            params={"ports": "top-1000"},
        )

        if self.is_available:
            return await self._run_clawteam_task(task)
        else:
            task.status = "skipped"
            return task

    # ── Paid Agent Tasks ──────────────────────────────────────────────────────

    async def dispatch_chain_analysis(self, chains: List[dict],
                                       findings: Dict[str, List],
                                       force: bool = False) -> AgentTask:
        """
        Dispatch attack chain analysis to paid Claude Code agent.
        Requires budget approval.
        """
        est_cost = 0.05  # Estimated cost for chain analysis
        task = AgentTask(
            task_id=f"chain_{int(time.time())}",
            agent_type="paid",
            agent_name="claude_code_analyst",
            task_type="chain_analysis",
            target="",
            params={"chains_count": len(chains),
                    "findings_count": sum(len(v) for v in findings.values())},
            cost_usd=est_cost,
        )

        if not self.can_spend(est_cost):
            task.status = "budget_exceeded"
            task.error = (f"Daily budget ${self.cfg.daily_budget_usd} exceeded "
                         f"(spent: ${self._daily_spent:.2f})")
            log.warning("[CLAWTEAM] %s", task.error)
            return task

        if not force and not self.cfg.auto_paid:
            task.status = "requires_approval"
            task.error = "Paid agent requires user approval (set auto_paid=True or force=True)"
            log.info("[CLAWTEAM] Chain analysis requires approval (est. $%.4f)", est_cost)
            return task

        if self.is_available:
            return await self._run_clawteam_task(task)
        else:
            task.status = "skipped"
            task.result = {"note": "ClawTeam unavailable — using built-in AI"}
            return task

    async def dispatch_report_writing(self, findings: Dict[str, List],
                                       target: str, platform: str,
                                       force: bool = False) -> AgentTask:
        """Dispatch professional report writing to paid agent."""
        est_cost = 0.08
        task = AgentTask(
            task_id=f"report_{int(time.time())}",
            agent_type="paid",
            agent_name="claude_code_reporter",
            task_type="report_writing",
            target=target,
            params={"platform": platform,
                    "findings_count": sum(len(v) for v in findings.values())},
            cost_usd=est_cost,
        )

        if not self.can_spend(est_cost):
            task.status = "budget_exceeded"
            task.error = f"Daily budget exceeded"
            return task

        if not force and not self.cfg.auto_paid:
            task.status = "requires_approval"
            return task

        if self.is_available:
            return await self._run_clawteam_task(task)
        else:
            task.status = "skipped"
            return task

    # ── ClawTeam CLI Execution ────────────────────────────────────────────────

    async def _run_clawteam_task(self, task: AgentTask) -> AgentTask:
        """Execute a task via ClawTeam CLI."""
        from core.scan_engine_v2 import run_cmd

        task.status = "running"
        task.started_at = time.time()

        try:
            # Build ClawTeam command
            cmd = self._build_clawteam_cmd(task)
            log.info("[CLAWTEAM] Dispatching %s → %s: %s",
                     task.agent_name, task.task_type, cmd[:100])

            ok, output = await run_cmd(cmd, timeout=300)

            task.finished_at = time.time()
            if ok:
                task.status = "completed"
                task.result = self._parse_clawteam_output(output)
                log.info("[CLAWTEAM] %s completed in %.1fs",
                         task.task_type, task.duration_sec())
            else:
                task.status = "failed"
                task.error = output[:200]
                log.warning("[CLAWTEAM] %s failed: %s",
                           task.task_type, task.error[:100])

        except Exception as e:
            task.status = "failed"
            task.error = str(e)
            task.finished_at = time.time()
            log.error("[CLAWTEAM] Error: %s", e)

        # Record cost for paid tasks
        if task.agent_type == "paid" and task.status == "completed":
            self._record_cost(task)

        self._tasks.append(task)
        return task

    def _build_clawteam_cmd(self, task: AgentTask) -> str:
        """Build the ClawTeam CLI command string."""
        import shlex

        base = self.cfg.clawteam_bin
        team = self.cfg.team_name

        if task.task_type == "recon":
            return (f"{base} team run {team} --agent {task.agent_name} "
                    f"--task recon --target {shlex.quote(task.target)} "
                    f"--output json")

        elif task.task_type == "nuclei_scan":
            mode = task.params.get("mode", "standard")
            return (f"{base} team run {team} --agent {task.agent_name} "
                    f"--task nuclei --target {shlex.quote(task.target)} "
                    f"--mode {mode} --output json")

        elif task.task_type == "port_scan":
            return (f"{base} team run {team} --agent {task.agent_name} "
                    f"--task portscan --target {shlex.quote(task.target)} "
                    f"--output json")

        elif task.task_type == "chain_analysis":
            # Write chain data to temp file for the agent
            data_file = self.workspace / f"clawteam_chains_{task.task_id}.json"
            data_file.write_text(json.dumps(task.params, default=str))
            return (f"{base} team run {team} --agent {task.agent_name} "
                    f"--task analyze-chains --data {data_file} --output json")

        elif task.task_type == "report_writing":
            return (f"{base} team run {team} --agent {task.agent_name} "
                    f"--task write-report --target {shlex.quote(task.target)} "
                    f"--platform {task.params.get('platform', 'intigriti')} "
                    f"--output json")

        return f"{base} team status {team}"

    def _parse_clawteam_output(self, output: str) -> Any:
        """Parse ClawTeam JSON output."""
        try:
            # Try to parse as JSON
            for line in output.strip().splitlines():
                line = line.strip()
                if line.startswith("{") or line.startswith("["):
                    return json.loads(line)
            return {"raw": output[:1000]}
        except (json.JSONDecodeError, Exception):
            return {"raw": output[:1000]}

    # ── Team Management ───────────────────────────────────────────────────────

    async def spawn_team(self) -> bool:
        """Spawn the pentest-swarm team if not already running."""
        if not self.is_available:
            return False

        from core.scan_engine_v2 import run_cmd
        cmd = f"{self.cfg.clawteam_bin} team spawn-team {self.cfg.team_name}"
        ok, output = await run_cmd(cmd, timeout=30)
        if ok:
            log.info("[CLAWTEAM] Team '%s' spawned", self.cfg.team_name)
        else:
            log.warning("[CLAWTEAM] Failed to spawn team: %s", output[:100])
        return ok

    async def team_status(self) -> Dict:
        """Get team status."""
        if not self.is_available:
            return {"status": "unavailable", "reason": "ClawTeam not installed"}

        from core.scan_engine_v2 import run_cmd
        cmd = f"{self.cfg.clawteam_bin} team status {self.cfg.team_name}"
        ok, output = await run_cmd(cmd, timeout=10)
        return self._parse_clawteam_output(output) if ok else {"status": "error"}

    # ── Summary ───────────────────────────────────────────────────────────────

    def summary(self) -> Dict:
        completed = [t for t in self._tasks if t.status == "completed"]
        failed = [t for t in self._tasks if t.status == "failed"]
        free_count = sum(1 for t in completed if t.agent_type == "free")
        paid_count = sum(1 for t in completed if t.agent_type == "paid")

        return {
            "enabled": self.cfg.enabled,
            "available": self.is_available,
            "tasks_dispatched": len(self._tasks),
            "completed": len(completed),
            "failed": len(failed),
            "free_agents_used": free_count,
            "paid_agents_used": paid_count,
            "daily_spent_usd": round(self._daily_spent, 4),
            "daily_budget_usd": self.cfg.daily_budget_usd,
            "tasks": [
                {"id": t.task_id, "type": t.task_type,
                 "agent": t.agent_name, "status": t.status,
                 "duration": t.duration_sec(), "cost": t.cost_usd}
                for t in self._tasks
            ],
        }
