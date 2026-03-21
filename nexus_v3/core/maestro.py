"""
core/maestro.py — MAESTRO Dynamic Resource Manager v3.0 OMNI
Monitors RAM/CPU/GPU in real-time and adjusts system-wide behavior.
States: MAX_POWER → THROTTLED → CRITICAL → EMERGENCY
"""
from __future__ import annotations
import asyncio, logging, time
from dataclasses import dataclass, field
from typing import List, Optional
log = logging.getLogger("nexus.maestro")

try:
    import psutil; _PSUTIL_OK = True
except ImportError:
    _PSUTIL_OK = False; log.warning("[MAESTRO] psutil not installed")
try:
    import GPUtil; _GPUTIL_OK = True
except ImportError:
    _GPUTIL_OK = False

class SystemState:
    MODE="MAX_POWER"; AI_ENABLED=True; LOCAL_AI_ON=True
    CONCURRENCY=50; SCAN_DELAY=0.1; CHAIN_DEPTH=5; WORKERS=8
    RAM_PCT=0.0; CPU_PCT=0.0; GPU_PCT=0.0; HEALTH_SCORE=100
    RUNNING=True
    @classmethod
    def snapshot(cls):
        return dict(mode=cls.MODE,ai_enabled=cls.AI_ENABLED,local_ai=cls.LOCAL_AI_ON,
                    concurrency=cls.CONCURRENCY,delay=cls.SCAN_DELAY,
                    ram=cls.RAM_PCT,cpu=cls.CPU_PCT,gpu=cls.GPU_PCT,health=cls.HEALTH_SCORE)

@dataclass
class MaestroConfig:
    ram_throttle:float=75.0; ram_critical:float=90.0; ram_emergency:float=95.0
    cpu_throttle:float=85.0; cpu_critical:float=95.0
    gpu_throttle:float=80.0; gpu_critical:float=93.0
    poll_interval:float=3.0; recovery_grace:float=10.0

def _rank(m): return {"MAX_POWER":3,"THROTTLED":2,"CRITICAL":1,"EMERGENCY":0}.get(m,0)

class MaestroResourceManager:
    def __init__(self, cfg=None):
        self.cfg=cfg or MaestroConfig()
        self._downgrade_ts=0.0; self._tick=0; self.alerts:List[str]=[]

    def _measure(self):
        ram=cpu=gpu=0.0
        if _PSUTIL_OK:
            try: ram=psutil.virtual_memory().percent; cpu=psutil.cpu_percent(interval=0.2)
            except Exception: pass
        if _GPUTIL_OK:
            try:
                gs=GPUtil.getGPUs()
                if gs: gpu=gs[0].load*100
            except Exception: pass
        return ram,cpu,gpu

    def _health(self,r,c,g):
        p=max(0,r-50)*1.2+max(0,c-60)*0.8+max(0,g-60)*0.5
        return max(0,min(100,int(100-p)))

    def _apply(self,ram,cpu,gpu):
        c=self.cfg; prev=SystemState.MODE
        if ram>=c.ram_emergency or cpu>=99: new="EMERGENCY"
        elif ram>=c.ram_critical or cpu>=c.cpu_critical or gpu>=c.gpu_critical: new="CRITICAL"
        elif ram>=c.ram_throttle or cpu>=c.cpu_throttle or gpu>=c.gpu_throttle: new="THROTTLED"
        else: new="MAX_POWER"
        if _rank(new)>_rank(prev):
            if time.time()-self._downgrade_ts<c.recovery_grace: new=prev
            else: self._downgrade_ts=0.0
        elif _rank(new)<_rank(prev): self._downgrade_ts=time.time()
        SystemState.MODE=new; SystemState.RAM_PCT=round(ram,1)
        SystemState.CPU_PCT=round(cpu,1); SystemState.GPU_PCT=round(gpu,1)
        SystemState.HEALTH_SCORE=self._health(ram,cpu,gpu)
        if new=="EMERGENCY":
            SystemState.CONCURRENCY=2;SystemState.WORKERS=2;SystemState.SCAN_DELAY=2.0
            SystemState.AI_ENABLED=False;SystemState.LOCAL_AI_ON=False;SystemState.CHAIN_DEPTH=2
        elif new=="CRITICAL":
            SystemState.CONCURRENCY=5;SystemState.WORKERS=3;SystemState.SCAN_DELAY=1.0
            SystemState.AI_ENABLED=False;SystemState.LOCAL_AI_ON=False;SystemState.CHAIN_DEPTH=3
        elif new=="THROTTLED":
            SystemState.CONCURRENCY=15;SystemState.WORKERS=5;SystemState.SCAN_DELAY=0.4
            SystemState.AI_ENABLED=True;SystemState.LOCAL_AI_ON=gpu<c.gpu_throttle;SystemState.CHAIN_DEPTH=4
        else:
            SystemState.CONCURRENCY=50;SystemState.WORKERS=8;SystemState.SCAN_DELAY=0.1
            SystemState.AI_ENABLED=True;SystemState.LOCAL_AI_ON=True;SystemState.CHAIN_DEPTH=5
        if new!=prev:
            icon={"MAX_POWER":"✅","THROTTLED":"⚠️","CRITICAL":"🚨","EMERGENCY":"🆘"}.get(new,"?")
            log.warning("[MAESTRO] %s %s→%s | RAM:%.0f%% CPU:%.0f%% GPU:%.0f%%",icon,prev,new,ram,cpu,gpu)
            self.alerts.append(f"{new} RAM={ram:.0f}%")

    async def monitor_heartbeat(self):
        log.info("[MAESTRO] 🎼 Started — polling every %.0fs",self.cfg.poll_interval)
        SystemState.RUNNING=True
        while SystemState.RUNNING:
            try:
                r,c,g=self._measure(); self._apply(r,c,g)
                self._tick+=1
                if self._tick%20==0:
                    s=SystemState.snapshot()
                    log.debug("[MAESTRO] ♥ Health:%d%% %s RAM:%.0f%% CPU:%.0f%%",s["health"],s["mode"],s["ram"],s["cpu"])
            except Exception as e: log.error("[MAESTRO] Error: %s",e)
            await asyncio.sleep(self.cfg.poll_interval)

    def status_line(self):
        s=SystemState.snapshot()
        return f"[MAESTRO] {s['mode']} | Health:{s['health']}% | RAM:{s['ram']:.0f}% CPU:{s['cpu']:.0f}% GPU:{s['gpu']:.0f}%"
