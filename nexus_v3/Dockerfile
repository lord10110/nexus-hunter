# NEXUS HUNTER v3.0 OMNI — Complete Dockerfile (All 90 tools from Arsenal v8)
# Build: docker build -t nexus-omni:latest .
# Run:   docker run -it --rm \
#          -v %USERPROFILE%/nexus_workspace:/nexus_workspace \
#          --env-file .env nexus-omni:latest \
#          -t https://target.com -m standard --notify

FROM kalilinux/kali-rolling:latest

ENV DEBIAN_FRONTEND=noninteractive
ENV TZ=UTC
ENV GOPATH=/root/go
ENV GOBIN=/root/go/bin
ENV PATH="${GOBIN}:/usr/local/go/bin:${PATH}"

# ── System + Kali packages ────────────────────────────────────────────────────
RUN apt-get update -qq && apt-get install -y --no-install-recommends \
    python3 python3-pip python3-dev \
    golang-go \
    git curl wget unzip make gcc \
    dnsutils iputils-ping netcat-openbsd \
    # Kali security tools
    nmap \
    sqlmap \
    nikto \
    sslscan \
    gobuster \
    ffuf \
    whatweb \
    wafw00f \
    feroxbuster \
    # Utils
    chromium-driver \
    ca-certificates tzdata jq \
    && rm -rf /var/lib/apt/lists/*

# ── Go tools — Recon & Discovery ─────────────────────────────────────────────
RUN go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest   2>/dev/null || true
RUN go install github.com/tomnomnom/assetfinder@latest                         2>/dev/null || true
RUN go install github.com/projectdiscovery/httpx/cmd/httpx@latest              2>/dev/null || true
RUN go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest                2>/dev/null || true
RUN go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest           2>/dev/null || true
RUN go install github.com/lc/gau/v2/cmd/gau@latest                            2>/dev/null || true
RUN go install github.com/tomnomnom/waybackurls@latest                         2>/dev/null || true
RUN go install github.com/hakluke/hakrawler@latest                             2>/dev/null || true
RUN go install github.com/jaeles-project/gospider@latest                       2>/dev/null || true
RUN go install github.com/projectdiscovery/katana/cmd/katana@latest            2>/dev/null || true

# ── Go tools — DNS ────────────────────────────────────────────────────────────
RUN go install github.com/d3mondev/puredns/v2@latest                           2>/dev/null || true
RUN go install github.com/projectdiscovery/shuffledns/cmd/shuffledns@latest    2>/dev/null || true
RUN go install github.com/infosec-au/altdns@latest                            2>/dev/null || true

# ── Go tools — Utils ──────────────────────────────────────────────────────────
RUN go install github.com/tomnomnom/anew@latest                                2>/dev/null || true
RUN go install github.com/tomnomnom/gf@latest                                  2>/dev/null || true
RUN go install github.com/tomnomnom/qsreplace@latest                           2>/dev/null || true
RUN go install github.com/tomnomnom/httprobe@latest                            2>/dev/null || true
RUN go install github.com/tomnomnom/gron@latest                               2>/dev/null || true
RUN go install github.com/tomnomnom/unfurl@latest                             2>/dev/null || true
RUN go install github.com/smaranchand/bucky@latest                            2>/dev/null || true

# ── Go tools — Vulnerability Scanning ────────────────────────────────────────
RUN go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest         2>/dev/null || true
RUN go install github.com/hahwul/dalfox/v2@latest                             2>/dev/null || true
RUN go install github.com/LukaSikic/subzy@latest                              2>/dev/null || true
RUN go install github.com/haccer/subjack@latest                               2>/dev/null || true
RUN go install github.com/dwisiswant0/crlfuzz@latest                          2>/dev/null || true
RUN go install github.com/Emoe/kxss@latest                                    2>/dev/null || true
RUN go install github.com/jaeles-project/jaeles@latest                        2>/dev/null || true
RUN go install github.com/ethicalhackingplayground/corsme@latest               2>/dev/null || true
RUN go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest 2>/dev/null || true

# ── Go tools — Secrets & Info ─────────────────────────────────────────────────
RUN go install github.com/channyein1337/jsleak@latest                         2>/dev/null || true
RUN go install github.com/trufflesecurity/trufflehog/v3@latest                 2>/dev/null || true
RUN go install github.com/gitleaks/gitleaks@latest                            2>/dev/null || true

# ── Go tools — Notify ─────────────────────────────────────────────────────────
RUN go install github.com/projectdiscovery/notify/cmd/notify@latest            2>/dev/null || true

# ── Python tools ──────────────────────────────────────────────────────────────
# tplmap — SSTI scanner
RUN git clone --depth 1 https://github.com/epinna/tplmap.git /opt/tplmap \
    && pip3 install --break-system-packages --no-cache-dir \
       -r /opt/tplmap/requirements.txt \
    && ln -sf /opt/tplmap/tplmap.py /usr/local/bin/tplmap \
    && chmod +x /opt/tplmap/tplmap.py \
    || echo "tplmap install failed"

# SSRFmap — SSRF scanner
RUN git clone --depth 1 https://github.com/swisskyrepo/SSRFmap.git /opt/ssrfmap \
    && pip3 install --break-system-packages --no-cache-dir \
       -r /opt/ssrfmap/requirements.txt \
    && printf '#!/bin/bash\npython3 /opt/ssrfmap/ssrfmap.py "$@"\n' \
       > /usr/local/bin/ssrfmap \
    && chmod +x /usr/local/bin/ssrfmap \
    || echo "ssrfmap install failed"

# jwt_tool — JWT testing
RUN git clone --depth 1 https://github.com/ticarpi/jwt_tool.git /opt/jwt_tool \
    && pip3 install --break-system-packages --no-cache-dir \
       -r /opt/jwt_tool/requirements.txt \
    && printf '#!/bin/bash\npython3 /opt/jwt_tool/jwt_tool.py "$@"\n' \
       > /usr/local/bin/jwt_tool \
    && chmod +x /usr/local/bin/jwt_tool \
    || echo "jwt_tool install failed"

# smuggler — HTTP Request Smuggling
RUN git clone --depth 1 https://github.com/defparam/smuggler.git /opt/smuggler \
    && printf '#!/bin/bash\npython3 /opt/smuggler/smuggler.py "$@"\n' \
       > /usr/local/bin/smuggler \
    && chmod +x /usr/local/bin/smuggler \
    || echo "smuggler install failed"

# CORScanner
RUN git clone --depth 1 https://github.com/chenjj/CORScanner.git /opt/corscanner \
    && pip3 install --break-system-packages --no-cache-dir \
       -r /opt/corscanner/requirements.txt \
    && printf '#!/bin/bash\npython3 /opt/corscanner/cors_scan.py "$@"\n' \
       > /usr/local/bin/corscanner \
    && chmod +x /usr/local/bin/corscanner \
    || echo "corscanner install failed"

# Ghauri — Advanced SQLi
RUN git clone --depth 1 https://github.com/r0oth3x49/ghauri.git /opt/ghauri \
    && pip3 install --break-system-packages --no-cache-dir \
       -r /opt/ghauri/requirements.txt \
    && printf '#!/bin/bash\npython3 /opt/ghauri/ghauri.py "$@"\n' \
       > /usr/local/bin/ghauri \
    && chmod +x /usr/local/bin/ghauri \
    || echo "ghauri install failed"

# getJS — JavaScript file discovery
RUN git clone --depth 1 https://github.com/003random/getJS.git /opt/getjs \
    && go build -o /root/go/bin/getJS /opt/getjs/*.go \
    || echo "getJS install failed"

# uro — URL deduplication
RUN pip3 install --break-system-packages --no-cache-dir uro \
    || echo "uro install failed"

# cloudEnum — Cloud asset enumeration
RUN git clone --depth 1 https://github.com/initstring/cloud_enum.git /opt/cloudenum \
    && pip3 install --break-system-packages --no-cache-dir \
       -r /opt/cloudenum/requirements.txt \
    && printf '#!/bin/bash\npython3 /opt/cloudenum/cloud_enum.py "$@"\n' \
       > /usr/local/bin/cloudenum \
    && chmod +x /usr/local/bin/cloudenum \
    || echo "cloudenum install failed"

# aquatone — Visual recon screenshots
RUN wget -q https://github.com/michenriksen/aquatone/releases/download/v1.7.0/aquatone_linux_amd64_1.7.0.zip \
         -O /tmp/aquatone.zip \
    && unzip -q /tmp/aquatone.zip -d /tmp/aquatone \
    && mv /tmp/aquatone/aquatone /usr/local/bin/ \
    && chmod +x /usr/local/bin/aquatone \
    && rm -rf /tmp/aquatone* \
    || echo "aquatone install failed"

# findomain — Fast subdomain finder
RUN wget -q https://github.com/Findomain/Findomain/releases/latest/download/findomain-linux-i386.zip \
         -O /tmp/findomain.zip \
    && unzip -q /tmp/findomain.zip -d /tmp/ \
    && mv /tmp/findomain /usr/local/bin/ \
    && chmod +x /usr/local/bin/findomain \
    && rm -f /tmp/findomain.zip \
    || echo "findomain install failed"

# nomore403 — 403 bypass
RUN wget -q https://github.com/devploit/nomore403/releases/latest/download/nomore403_linux_amd64 \
         -O /usr/local/bin/nomore403 \
    && chmod +x /usr/local/bin/nomore403 \
    || echo "nomore403 install failed"

# ── Update nuclei templates ───────────────────────────────────────────────────
RUN nuclei -update-templates -silent 2>/dev/null || true

# ── Python packages ───────────────────────────────────────────────────────────
WORKDIR /nexus

COPY requirements.txt .

RUN pip3 install --break-system-packages --no-cache-dir \
    aiohttp>=3.9.0 \
    psutil>=5.9.0 \
    pycryptodomex>=3.19.0 \
    requests>=2.31.0 \
    dnspython>=2.4.0 \
    rich>=13.7.0 \
    networkx>=3.2.0 \
    click>=8.1.0 \
    python-dotenv>=1.0.0 \
    beautifulsoup4 \
    lxml

# ChromaDB + RAG
ARG ENABLE_DISTILLATION=true
RUN if [ "$ENABLE_DISTILLATION" = "true" ]; then \
    pip3 install --break-system-packages --no-cache-dir \
        chromadb sentence-transformers \
    && echo "✅ ChromaDB installed" \
    || echo "⚠️  ChromaDB failed — SimpleMemory fallback"; \
    fi

# ── Copy source ───────────────────────────────────────────────────────────────
COPY . .

# ── Auto-update script ────────────────────────────────────────────────────────
RUN printf '#!/bin/bash\n\
echo "🔄 Updating NEXUS HUNTER tools..."\n\
echo "📦 nuclei templates..."\n\
nuclei -update-templates -silent\n\
echo "🔧 Go tools..."\n\
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest 2>/dev/null\n\
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest 2>/dev/null\n\
go install github.com/projectdiscovery/httpx/cmd/httpx@latest 2>/dev/null\n\
go install github.com/projectdiscovery/katana/cmd/katana@latest 2>/dev/null\n\
go install github.com/hahwul/dalfox/v2@latest 2>/dev/null\n\
go install github.com/lc/gau/v2/cmd/gau@latest 2>/dev/null\n\
go install github.com/tomnomnom/waybackurls@latest 2>/dev/null\n\
go install github.com/LukaSikic/subzy@latest 2>/dev/null\n\
go install github.com/trufflesecurity/trufflehog/v3@latest 2>/dev/null\n\
go install github.com/gitleaks/gitleaks@latest 2>/dev/null\n\
go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest 2>/dev/null\n\
go install github.com/projectdiscovery/notify/cmd/notify@latest 2>/dev/null\n\
echo "✅ Update complete!"\n' \
    > /usr/local/bin/nexus-update \
    && chmod +x /usr/local/bin/nexus-update

# ── Workspace ─────────────────────────────────────────────────────────────────
RUN mkdir -p /nexus_workspace/reports \
             /nexus_workspace/notifications \
             /nexus_workspace/tool_runs \
             /nexus_workspace/ai_memory

VOLUME ["/nexus_workspace"]
ENV NEXUS_WORKSPACE=/nexus_workspace

# ── Final tool audit ──────────────────────────────────────────────────────────
RUN echo "╔══════════════════════════════════════╗" && \
    echo "║   NEXUS HUNTER — Full Tool Audit     ║" && \
    echo "╚══════════════════════════════════════╝" && \
    for tool in \
        subfinder assetfinder findomain httpx dnsx naabu puredns \
        gau waybackurls hakrawler gospider katana aquatone \
        nuclei dalfox subzy subjack nomore403 crlfuzz kxss interactsh \
        nmap sqlmap nikto sslscan gobuster ffuf feroxbuster whatweb wafw00f \
        trufflehog jsleak gitleaks \
        tplmap ssrfmap jwt_tool smuggler corscanner ghauri cloudenum uro \
        anew gf qsreplace notify; do \
        which $tool > /dev/null 2>&1 \
            && printf "  ✅ %-20s\n" "$tool" \
            || printf "  ❌ %-20s\n" "$tool"; \
    done && \
    echo "══════════════════════════════════════"

# ── Entrypoint ────────────────────────────────────────────────────────────────
ENTRYPOINT ["python3", "nexus.py"]
CMD ["--help"]