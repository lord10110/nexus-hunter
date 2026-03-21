"""
core/stealth.py — Stealth & Evasion Engine v3.0 OMNI
Rotating UA, smart jitter, WAF headers, DoH DNS, proxy rotation.
"""
from __future__ import annotations
import asyncio,logging,random,time,os
from typing import Optional,Dict,List
log=logging.getLogger("nexus.stealth")
try:
    import aiohttp; _AIO=True
except ImportError:
    _AIO=False

UAS=["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36",
     "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0",
     "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_1) AppleWebKit/605.1.15 Version/17.1 Safari/605.1.15",
     "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Edg/120.0.0.0",
     "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148"]
WAF_H={"cloudflare":{"CF-Connecting-IP":"1.1.1.1","X-Forwarded-For":"1.1.1.1","CF-IPCountry":"US"},
       "aws_waf":{"X-Amzn-Trace-Id":"Root=1-65000001-abc","X-Forwarded-For":"1.2.3.4"},
       "akamai":{"True-Client-IP":"1.2.3.4","X-Forwarded-For":"1.2.3.4"},
       "generic":{"X-Forwarded-For":"127.0.0.1","X-Real-IP":"127.0.0.1","X-Originating-IP":"127.0.0.1"}}
DOH=["https://cloudflare-dns.com/dns-query","https://dns.google/dns-query","https://doh.opendns.com/dns-query"]

class StealthEngine:
    def __init__(self,waf="generic",proxies=None,min_delay=0.1,max_delay=1.5,retries=3):
        self.waf=waf; self.proxies=proxies or []; self._pi=0
        self.min_delay=min_delay; self.max_delay=max_delay; self.retries=retries
        self._reqs=0; self._429s=0; self._backoff_base=2.0

    def set_waf(self,w): self.waf=w.lower()

    def headers(self,extra=None):
        h={"User-Agent":random.choice(UAS),"Accept":"text/html,*/*;q=0.8",
           "Accept-Language":"en-US,en;q=0.9","Accept-Encoding":"gzip, deflate, br",
           "Connection":"keep-alive","Cache-Control":"no-cache"}
        h.update(WAF_H.get(self.waf,WAF_H["generic"]))
        if extra: h.update(extra)
        return h

    def proxy(self):
        if not self.proxies: return None
        p=self.proxies[self._pi%len(self.proxies)]; self._pi+=1; return p

    async def delay(self,status=200):
        from core.maestro import SystemState
        base=SystemState.SCAN_DELAY
        if status==429:
            self._429s+=1; wait=min(60,(self._backoff_base**self._429s)+random.uniform(0,1))
            log.warning("[STEALTH] 429 — backing off %.1fs",wait); await asyncio.sleep(wait); return
        else: self._429s=max(0,self._429s-1)
        await asyncio.sleep(max(0.05,base+random.uniform(-0.3,0.3)*base))

    async def fetch(self,url,timeout=15,extra=None,allow_redirects=True):
        if not _AIO: return None
        for attempt in range(self.retries):
            try:
                await self.delay()
                async with aiohttp.ClientSession() as s:
                    async with s.get(url,headers=self.headers(extra),proxy=self.proxy(),
                                     timeout=aiohttp.ClientTimeout(total=timeout),
                                     allow_redirects=allow_redirects,ssl=False) as r:
                        self._reqs+=1
                        if r.status==429: await self.delay(429); continue
                        if r.status<500: return await r.text(errors="replace")
            except asyncio.TimeoutError: log.debug("[STEALTH] Timeout %s",url[:60])
            except Exception as e: log.debug("[STEALTH] Error %s: %s",url[:50],str(e)[:40])
            if attempt<self.retries-1: await asyncio.sleep(2**attempt+random.random())
        return None

    async def doh(self,hostname):
        if not _AIO: return []
        url=f"{random.choice(DOH)}?name={hostname}&type=A"
        try:
            async with aiohttp.ClientSession() as s:
                async with s.get(url,headers={"Accept":"application/dns-json","User-Agent":UAS[0]},
                                 timeout=aiohttp.ClientTimeout(total=5)) as r:
                    if r.status==200:
                        d=await r.json(content_type=None)
                        return [a["data"] for a in d.get("Answer",[]) if a.get("type")==1]
        except: pass
        return []

    def stats(self): return dict(requests=self._reqs,rate_limit_hits=self._429s,waf=self.waf)
