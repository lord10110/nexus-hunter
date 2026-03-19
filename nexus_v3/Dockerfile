# NEXUS HUNTER v3.0 OMNI — Dockerfile
# Base: Kali Linux (pre-installed security tools)
# Compatible with Strix: docker run --gpus all nexus-omni:latest
#
# Build: docker build -t nexus-omni:latest .
# Run:   docker run -it --rm --gpus all \
#          -v ~/nexus_workspace:/nexus_workspace \
#          -e ANTHROPIC_API_KEY=$ANTHROPIC_API_KEY \
#          -e GROQ_API_KEY=$GROQ_API_KEY \
#          nexus-omni:latest \
#          nexus -t https://target.com -m standard --notify

FROM kalilinux/kali-rolling:latest

LABEL maintainer="NEXUS HUNTER v3.0 OMNI"
LABEL description="AI-Powered Bug Bounty System with Maestro Resource Manager"

# ── System packages ───────────────────────────────────────────────────────────
RUN apt-get update -qq && apt-get install -y --no-install-recommends \
    python3 python3-pip python3-dev \
    golang-go \
    git curl wget unzip \
    dnsutils \
    nmap \
    && rm -rf /var/lib/apt/lists/*

# ── Go tools ──────────────────────────────────────────────────────────────────
ENV GOPATH=/root/go
ENV PATH="$GOPATH/bin:$PATH"

RUN go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest     2>/dev/null || true && \
    go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest               2>/dev/null || true && \
    go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest           2>/dev/null || true && \
    go install -v github.com/projectdiscovery/katana/cmd/katana@latest              2>/dev/null || true && \
    go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest             2>/dev/null || true && \
    go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest                 2>/dev/null || true && \
    go install -v github.com/lc/gau/v2/cmd/gau@latest                              2>/dev/null || true && \
    go install -v github.com/tomnomnom/waybackurls@latest                           2>/dev/null || true && \
    go install -v github.com/tomnomnom/assetfinder@latest                           2>/dev/null || true && \
    go install -v github.com/hahwul/dalfox/v2@latest                               2>/dev/null || true && \
    go install -v github.com/LukaSikic/subzy@latest                                2>/dev/null || true && \
    go install -v github.com/channyein1337/jsleak@latest                           2>/dev/null || true

# Update nuclei templates
RUN nuclei -update-templates 2>/dev/null || true

# ── Python packages ───────────────────────────────────────────────────────────
WORKDIR /nexus

COPY requirements.txt .
RUN pip3 install --break-system-packages --no-cache-dir -r requirements.txt

# Distillation packages (optional — larger image)
ARG ENABLE_DISTILLATION=false
RUN if [ "$ENABLE_DISTILLATION" = "true" ]; then \
    pip3 install --break-system-packages chromadb sentence-transformers; \
    fi

# ── Copy source ───────────────────────────────────────────────────────────────
COPY . .

# ── Workspace volume ──────────────────────────────────────────────────────────
VOLUME ["/nexus_workspace"]
ENV NEXUS_WORKSPACE=/nexus_workspace

# ── Entrypoint ────────────────────────────────────────────────────────────────
ENTRYPOINT ["python3", "nexus.py"]
CMD ["--help"]
