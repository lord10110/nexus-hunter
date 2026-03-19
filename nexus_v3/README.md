# NEXUS HUNTER v3.0 OMNI
## AI-Powered Bug Bounty Orchestration System

---

## ما الجديد في v3.0؟

| المكوّن | v2 | v3.0 OMNI |
|---------|-----|-----------|
| 🎼 **Maestro** | ❌ | ✅ مراقب موارد حي (CPU/RAM/GPU) |
| 🧠 **AI** | Claude فقط | Claude → Groq → Gemini → Ollama → Rules |
| 📚 **التعلم** | SQLite بسيط | ChromaDB + RAG تقطير معرفة السحابة |
| ⛓ **Chains** | 12 نمط ثابت | Graph Engine ديناميكي بلا حدود |
| 🔧 **Tools** | توقف عند الفشل | Orchestrator مع fallback تلقائي |
| 📢 **Notifications** | Discord/Slack | Discord/Slack/Telegram/Email/Apprise/File |
| 🐳 **Docker** | GPU يدوي | `--gpus all` مدمج |

---

## التثبيت السريع

```bash
# 1. بناء الصورة
docker build -t nexus-omni:latest .

# 2. إعداد المفاتيح في .env
cp .env.example .env
# أضف مفاتيحك

# 3. تشغيل فحص
docker run -it --rm --gpus all \
  -v ~/nexus_workspace:/nexus_workspace \
  --env-file .env \
  nexus-omni:latest \
  -t https://target.com -m standard --notify
```

---

## متغيرات البيئة

```bash
# ── AI (أضف واحداً على الأقل) ──────────────────────────────────────
ANTHROPIC_API_KEY=sk-ant-...          # Claude (الأعلى دقة)
GROQ_API_KEY=gsk_...                  # مجاني — console.groq.com
GEMINI_API_KEY=AIza...                # مجاني — aistudio.google.com
OLLAMA_URL=http://localhost:11434/api/generate  # محلي بدون إنترنت
OLLAMA_MODEL=llama3                   # أو mistral, phi3

# ── منصات Bug Bounty ──────────────────────────────────────────────
INTIGRITI_TOKEN=your_token
YESWEHACK_TOKEN=your_token
YESWEHACK_EMAIL=your@email.com

# ── الإشعارات ───────────────────────────────────────────────────────
NEXUS_DISCORD_WEBHOOK=https://discord.com/api/webhooks/...
NEXUS_SLACK_WEBHOOK=https://hooks.slack.com/...
NEXUS_TELEGRAM_TOKEN=bot_token
NEXUS_TELEGRAM_CHAT_ID=chat_id
NEXUS_SMTP_HOST=smtp.gmail.com
NEXUS_SMTP_TO=you@email.com

# ── قاعدة البيانات ───────────────────────────────────────────────────
NEXUS_DB_KEY=your_secret_passphrase   # AES-256-GCM encryption
```

---

## أوامر الاستخدام

```bash
# فحص قياسي
nexus -t https://target.com

# فحص عميق مع إشعارات
nexus -t https://target.com -m deep --notify

# فحص سريع (critical/high فقط)
nexus -t https://target.com -m quick --no-ai

# مراقبة قائمة targets
nexus --monitor targets.txt --platform yeswehack --notify

# فحص حالة الأدوات
nexus --tool-audit

# فحص محركات الذكاء الاصطناعي
nexus --ai-status

# فحص نطاق المنصة
nexus --scope-check target.com

# فحص حالة المنصة
nexus --platform-status
```

---

## معمارية النظام

```
nexus -t TARGET
     │
     ├─ 🎼 Maestro (background)
     │    └─ CPU/RAM/GPU monitor → adjusts all agents dynamically
     │
     ├─ [0] Scope Check      → Intigriti / YesWeHack API
     ├─ [1] AI Planner       → scan strategy based on history
     ├─ [2] OSINT Research   → DNS, certs, Wayback, headers
     ├─ [3] Subdomain Enum   → subfinder / amass / DNS fallback
     ├─ [4] HTTP Probe       → httpx → live hosts
     ├─ [5] URL Discovery    → gau / waybackurls / katana
     ├─ [6] Nuclei Scan      → template vulnerability scan
     ├─ [7] JS Secrets       → jsleak / trufflehog
     ├─ [8] Takeover Check   → subzy
     │
     ├─ [9] Graph Chains     → networkx dynamic attack chains
     │
     ├─ [10] AI Analysis     → Claude → Groq → Gemini → Ollama → Rules
     │         + Knowledge Distillation → ChromaDB (RAG)
     │
     ├─ [11] Reports         → HTML + Markdown + JSON
     ├─ [12] Learning        → AES-256-GCM SQLite
     ├─ [13] Notify          → Discord/Slack/TG/Email/File
     └─ [14] Platform Submit → Intigriti/YesWeHack API
```

---

## Maestro — مراقب الموارد

الـ Maestro يعمل في الخلفية ويضبط النظام تلقائياً:

| الحالة | RAM | العمال | AI | التأخير |
|--------|-----|--------|----|----|
| MAX_POWER | < 75% | 8 | ✅ | 0.1s |
| THROTTLED | 75-90% | 5 | ✅ | 0.4s |
| CRITICAL | 90-95% | 3 | ❌ | 1.0s |
| EMERGENCY | > 95% | 2 | ❌ | 2.0s |

---

## محرك الذكاء الاصطناعي الهرمي

```
1. Claude API      ← الأعلى دقة (ANTHROPIC_API_KEY)
        ↓ فشل
2. Groq API        ← مجاني، سريع، Llama-3 70B (GROQ_API_KEY)
        ↓ فشل
3. Gemini API      ← مجاني، Google (GEMINI_API_KEY)
        ↓ فشل
4. Ollama Local    ← بدون إنترنت، GPU محلي + ChromaDB RAG
        ↓ فشل
5. Heuristics      ← قواعد regex + CVSS، يعمل دائماً
```

**التقطير:** كل تحليل من السحابة يُحفظ في ChromaDB محلياً.
عندما يعمل Ollama، يسترجع التحليلات المشابهة ويصبح أذكى مع الوقت.

---

## Strix Integration

```bash
# تشغيل مع Strix
strix -t https://TARGET.COM -m standard --instruction-file instruction.md

# أو Docker مباشرة مع GPU
docker run -it --rm --gpus all \
  -v ~/nexus_workspace:/nexus_workspace \
  --env-file .env \
  nexus-omni:latest \
  -t https://TARGET.COM -m deep --notify
```

---

## الأدوات المدعومة

| الفئة | الأدوات |
|-------|---------|
| Subdomains | subfinder, amass, assetfinder, findomain |
| HTTP | httpx, naabu |
| URLs | gau, waybackurls, katana |
| Scanning | nuclei |
| Takeover | subzy |
| Secrets | jsleak, trufflehog |
| Fallback | DNS Python socket (دائماً متاح) |

---

## ملفات الإخراج

```
~/nexus_workspace/
├── reports/
│   ├── nexus_TIMESTAMP.html      ← التقرير الرئيسي
│   ├── nexus_TIMESTAMP.md        ← Markdown للمنصات
│   └── nexus_TIMESTAMP.json      ← بيانات كاملة
├── notifications/
│   └── nexus_TIMESTAMP.txt       ← إشعار محلي دائم
├── tool_runs/
│   └── nuclei_*.json             ← نتائج الأدوات
├── ai_memory/
│   └── nexus_v3/                 ← ChromaDB (تقطير المعرفة)
└── knowledge.db                  ← AES-256-GCM SQLite
```
