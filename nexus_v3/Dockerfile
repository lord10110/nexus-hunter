# NEXUS HUNTER v3.0 OMNI — Dockerfile
# Base: Kali Linux with all security tools
#
# Build:
#   docker build -t nexus-omni:latest .
#
# Build with ChromaDB/RAG:
#   docker build --build-arg ENABLE_DISTILLATION=true -t nexus-omni:latest .
#
# Run (Windows):
#   docker run -it --rm \
#     -v %USERPROFILE%/nexus_workspace:/nexus_workspace \
#     --env-file .env \
#     nexus-omni:latest \
#     -t https://target.com -m standard --notify
#
# Run with GPU (NVIDIA):
#   docker run -it --rm --gpus all \
#     -v %USERPROFILE%/nexus_workspace:/nexus_workspace \
#     --env-file .env \
#     nexus-omni:latest \
#     -t https://target.com -m deep --notify

FROM kalilinux/kali-rolling:latest

LABEL maintainer="NEXUS HUNTER v3.0 OMNI"
LABEL description="AI-Powered Bug Bounty System with Maestro Resource Manager"

# ── Avoid interactive prompts ─────────────────────────────────────────────────
ENV DEBIAN_FRONTEND=noninteractive
ENV TZ=UTC

# ── System packages ───────────────────────────────────────────────────────────
RUN apt-get update -qq && apt-get install -y --no-install-recommends \
    python3 \
    python3-pip \
    python3-dev \
    golang-go \
    git \
    curl \
    wget \
    unzip \
    make \
    gcc \
    dnsutils \
    iputils-ping \
    nmap \
    ca-certificates \
    tzdata \
    && rm -rf /var/lib/apt/lists/*

# ── Go environment ────────────────────────────────────────────────────────────
ENV GOPATH=/root/go
ENV GOBIN=/root/go/bin
ENV PATH="${GOBIN}:/usr/local/go/bin:${PATH}"

# ── Go security tools (each on separate RUN for better layer caching) ─────────
RUN go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest \
    2>/dev/null || echo "subfinder install failed"

RUN go install github.com/projectdiscovery/httpx/cmd/httpx@latest \
    2>/dev/null || echo "httpx install failed"

RUN go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest \
    2>/dev/null || echo "nuclei install failed"

RUN go install github.com/projectdiscovery/katana/cmd/katana@latest \
    2>/dev/null || echo "katana install failed"

RUN go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest \
    2>/dev/null || echo "naabu install failed"

RUN go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest \
    2>/dev/null || echo "dnsx install failed"

RUN go install github.com/lc/gau/v2/cmd/gau@latest \
    2>/dev/null || echo "gau install failed"

RUN go install github.com/tomnomnom/waybackurls@latest \
    2>/dev/null || echo "waybackurls install failed"

RUN go install github.com/tomnomnom/assetfinder@latest \
    2>/dev/null || echo "assetfinder install failed"

RUN go install github.com/hahwul/dalfox/v2@latest \
    2>/dev/null || echo "dalfox install failed"

RUN go install github.com/LukaSikic/subzy@latest \
    2>/dev/null || echo "subzy install failed"

RUN go install github.com/channyein1337/jsleak@latest \
    2>/dev/null || echo "jsleak install failed"

# ── Update nuclei templates ───────────────────────────────────────────────────
RUN nuclei -update-templates -silent 2>/dev/null || echo "nuclei templates update skipped"

# ── Python setup ──────────────────────────────────────────────────────────────
WORKDIR /nexus

COPY requirements.txt .

# Core Python packages
RUN pip3 install --break-system-packages --no-cache-dir \
    aiohttp>=3.9.0 \
    psutil>=5.9.0 \
    pycryptodomex>=3.19.0 \
    requests>=2.31.0 \
    dnspython>=2.4.0 \
    rich>=13.7.0 \
    networkx>=3.2.0 \
    click>=8.1.0 \
    python-dotenv>=1.0.0

# ChromaDB + RAG (optional — larger image, longer build)
ARG ENABLE_DISTILLATION=true
RUN if [ "$ENABLE_DISTILLATION" = "true" ]; then \
    pip3 install --break-system-packages --no-cache-dir \
        chromadb \
        sentence-transformers \
    && echo "ChromaDB installed successfully" \
    || echo "ChromaDB install failed — SimpleMemory fallback will be used"; \
    fi

# ── Copy source code ──────────────────────────────────────────────────────────
COPY . .

# ── Create workspace directories ─────────────────────────────────────────────
RUN mkdir -p /nexus_workspace/reports \
             /nexus_workspace/notifications \
             /nexus_workspace/tool_runs \
             /nexus_workspace/ai_memory

# ── Workspace volume ──────────────────────────────────────────────────────────
VOLUME ["/nexus_workspace"]
ENV NEXUS_WORKSPACE=/nexus_workspace

# ── Verify tools at build time ────────────────────────────────────────────────
RUN echo "=== Installed Go tools ===" && \
    { which nuclei    && echo "✅ nuclei"    ; } || echo "❌ nuclei" && \
    { which subfinder && echo "✅ subfinder" ; } || echo "❌ subfinder" && \
    { which httpx     && echo "✅ httpx"     ; } || echo "❌ httpx" && \
    { which gau       && echo "✅ gau"       ; } || echo "❌ gau" && \
    { which katana    && echo "✅ katana"    ; } || echo "❌ katana" && \
    { which subzy     && echo "✅ subzy"     ; } || echo "❌ subzy" && \
    echo "=== Build complete ==="

# ── Entrypoint ────────────────────────────────────────────────────────────────
ENTRYPOINT ["python3", "nexus.py"]
CMD ["--help"]
