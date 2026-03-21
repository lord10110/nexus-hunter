"""
core/notifier.py — Multi-Channel Notification Engine v3.0 OMNI
===============================================================
Channels (in priority order):
  1. Discord Webhook
  2. Slack Webhook
  3. Telegram Bot
  4. Email SMTP
  5. Apprise (80+ platforms)
  6. Local file (always works — last resort)

Set via environment variables. Missing channels are skipped gracefully.
"""
from __future__ import annotations

import asyncio
import logging
import os
import smtplib
from datetime import datetime
from email.mime.text import MIMEText
from pathlib import Path
from typing import Dict, List

log = logging.getLogger("nexus.notifier")

try:
    import aiohttp; _AIO = True
except ImportError:
    _AIO = False

try:
    import apprise; _APPRISE = True
except ImportError:
    _APPRISE = False


class NotificationEngine:
    """Send scan results to multiple notification channels with full fallback."""

    def __init__(self, workspace: Path):
        self.workspace = workspace
        self._dir = workspace / "notifications"
        self._dir.mkdir(exist_ok=True)

        self.discord  = os.getenv("NEXUS_DISCORD_WEBHOOK", "")
        self.slack    = os.getenv("NEXUS_SLACK_WEBHOOK", "")
        self.tg_token = os.getenv("NEXUS_TELEGRAM_TOKEN", "")
        self.tg_chat  = os.getenv("NEXUS_TELEGRAM_CHAT_ID", "")
        self.smtp_host= os.getenv("NEXUS_SMTP_HOST", "")
        self.smtp_port= int(os.getenv("NEXUS_SMTP_PORT", "587"))
        self.smtp_user= os.getenv("NEXUS_SMTP_USER", "")
        self.smtp_pass= os.getenv("NEXUS_SMTP_PASS", "")
        self.smtp_to  = os.getenv("NEXUS_SMTP_TO", "")
        self.apprise_urls = [u for u in os.getenv("NEXUS_APPRISE_URLS","").split(",") if u.strip()]

    async def send(self, target: str, findings: Dict, chains: List,
                   bounty: int, session_id: str) -> Dict[str, bool]:
        total = sum(len(v) for v in findings.values())
        if total == 0:
            return {}

        crits = len(findings.get("critical", []))
        highs = len(findings.get("high", []))
        msg   = self._build(target, total, crits, highs, chains, bounty, session_id)
        sent: Dict[str, bool] = {}

        if self.discord:
            sent["discord"]  = await self._discord(msg, crits, highs)
        if self.slack:
            sent["slack"]    = await self._slack(msg)
        if self.tg_token and self.tg_chat:
            sent["telegram"] = await self._telegram(msg)
        if self.smtp_host and self.smtp_to:
            sent["email"]    = self._email(msg, target)
        if _APPRISE and self.apprise_urls:
            sent["apprise"]  = await self._apprise(msg)

        # Always write local file
        sent["local_file"] = self._local(msg, session_id)

        ok = [k for k,v in sent.items() if v]
        log.info("[NOTIFY] Sent via: %s", ", ".join(ok) or "local_file only")
        return sent

    def _build(self, target, total, crits, highs, chains, bounty, sid):
        ts = datetime.now().strftime("%Y-%m-%d %H:%M")
        top = chains[0].get("name","N/A") if chains else "N/A"
        return (
            f"🎯 NEXUS HUNTER v3 OMNI — SCAN COMPLETE\n"
            f"{'─'*42}\n"
            f"Target:    {target}\n"
            f"Time:      {ts}\n"
            f"Session:   {sid}\n\n"
            f"📊 FINDINGS\n"
            f"  🔴 Critical: {crits}\n"
            f"  🟠 High:     {highs}\n"
            f"  📊 Total:    {total}\n\n"
            f"⛓  Chains:    {len(chains)}\n"
            f"   Top:       {top}\n\n"
            f"💰 Bounty Est: €{bounty:,}\n"
            f"{'─'*42}\n"
            f"Reports saved to workspace."
        )

    async def _discord(self, msg, crits, highs) -> bool:
        if not _AIO: return False
        color = 0xFF0000 if crits else (0xFF8C00 if highs else 0x00AA00)
        # Discord embed description limit is 4096 chars
        desc = f"```\n{msg[:3900]}\n```"
        try:
            async with aiohttp.ClientSession() as s:
                async with s.post(self.discord,
                    json={"embeds":[{"title":"🎯 NEXUS HUNTER — Scan Complete",
                                     "description":desc,"color":color,
                                     "footer":{"text":"NEXUS HUNTER v3.0 OMNI"}}]},
                    timeout=aiohttp.ClientTimeout(total=10)) as r:
                    return r.status in (200, 204)
        except Exception as e:
            log.debug("[NOTIFY] Discord: %s", e); return False

    async def _slack(self, msg) -> bool:
        if not _AIO: return False
        try:
            async with aiohttp.ClientSession() as s:
                async with s.post(self.slack, json={"text": f"```{msg}```"},
                                  timeout=aiohttp.ClientTimeout(total=10)) as r:
                    return r.status == 200
        except Exception as e:
            log.debug("[NOTIFY] Slack: %s", e); return False

    async def _telegram(self, msg) -> bool:
        if not _AIO: return False
        try:
            url = f"https://api.telegram.org/bot{self.tg_token}/sendMessage"
            async with aiohttp.ClientSession() as s:
                async with s.post(url,
                    json={"chat_id":self.tg_chat,"text":f"<pre>{msg}</pre>","parse_mode":"HTML"},
                    timeout=aiohttp.ClientTimeout(total=10)) as r:
                    return r.status == 200
        except Exception as e:
            log.debug("[NOTIFY] Telegram: %s", e); return False

    def _email(self, msg, target) -> bool:
        try:
            m = MIMEText(msg, "plain")
            m["Subject"] = f"NEXUS HUNTER — {target}"
            m["From"]    = self.smtp_user
            m["To"]      = self.smtp_to
            with smtplib.SMTP(self.smtp_host, self.smtp_port, timeout=15) as srv:
                srv.starttls()
                if self.smtp_user and self.smtp_pass:
                    srv.login(self.smtp_user, self.smtp_pass)
                srv.sendmail(self.smtp_user, self.smtp_to, m.as_string())
            return True
        except Exception as e:
            log.debug("[NOTIFY] Email: %s", e); return False

    async def _apprise(self, msg) -> bool:
        try:
            ap = apprise.Apprise()
            for url in self.apprise_urls:
                ap.add(url)
            return bool(await ap.async_notify(title="NEXUS HUNTER", body=msg))
        except Exception as e:
            log.debug("[NOTIFY] Apprise: %s", e); return False

    def _local(self, msg, session_id) -> bool:
        try:
            (self._dir / f"{session_id}.txt").write_text(msg, encoding="utf-8")
            return True
        except: return False

    def configured(self) -> List[str]:
        ch = []
        if self.discord:      ch.append("discord")
        if self.slack:        ch.append("slack")
        if self.tg_token:     ch.append("telegram")
        if self.smtp_host:    ch.append("email")
        if _APPRISE and self.apprise_urls: ch.append("apprise")
        ch.append("local_file")
        return ch
