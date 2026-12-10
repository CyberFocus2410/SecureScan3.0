# SecureScan 3.0 AI/DPDP + Mobile + Cloud CSPM Sidecar
# Tags: securescan-mobile:local, securescan-ai:local, securescan-cloud:local

FROM python:3.11-slim-bookworm

USER root

RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends curl ca-certificates git nodejs npm tar gzip; \
    rm -rf /var/lib/apt/lists/*

# 1. Mobile SAST (MobSF mobsfscan)
RUN set -eux; \
    python3 -m venv /opt/mobile-venv; \
    /opt/mobile-venv/bin/pip install --no-cache-dir mobsfscan; \
    ln -sf /opt/mobile-venv/bin/mobsfscan /usr/local/bin/mobsfscan; \
    chmod -R a+rX /opt/mobile-venv

# 2. Microsoft Presidio Analyzer (en_core_web_sm + Indian DPDP recognizers) + ProtectAI ModelScan
COPY infrastructure/docker/scripts/presidio-cli /usr/local/bin/presidio-cli
RUN set -eux; \
    python3 -m venv /opt/ai-venv; \
    /opt/ai-venv/bin/pip install --no-cache-dir presidio-analyzer spacy modelscan; \
    /opt/ai-venv/bin/python -m spacy download en_core_web_sm; \
    ln -sf /opt/ai-venv/bin/modelscan /usr/local/bin/modelscan; \
    sed -i 's/\r$//' /usr/local/bin/presidio-cli; \
    chmod 0755 /usr/local/bin/presidio-cli; \
    chmod -R a+rX /opt/ai-venv

# 3. Promptfoo CLI (Node 22 LTS) + NVIDIA Garak (CPU-slim) & PyRIT endpoint harness
COPY infrastructure/docker/scripts/pyrit-cli /usr/local/bin/pyrit-cli
RUN set -eux; \
    curl -fsSL "https://nodejs.org/dist/v22.22.2/node-v22.22.2-linux-x64.tar.xz" -o /tmp/node.tar.xz; \
    tar -xJf /tmp/node.tar.xz -C /usr/local --strip-components=1; \
    rm -f /tmp/node.tar.xz; \
    mkdir -p /opt/promptfoo; \
    npm install --prefix /opt/promptfoo --no-audit --no-fund --ignore-scripts --fetch-retries=5 --fetch-timeout=180000 promptfoo@latest; \
    ln -sf /opt/promptfoo/node_modules/.bin/promptfoo /usr/local/bin/promptfoo; \
    npm cache clean --force || true; \
    python3 -m venv /opt/redteam-venv; \
    /opt/redteam-venv/bin/pip install --no-cache-dir --index-url https://download.pytorch.org/whl/cpu torch || true; \
    /opt/redteam-venv/bin/pip install --no-cache-dir garak requests || /opt/redteam-venv/bin/pip install --no-cache-dir requests; \
    if [ -x /opt/redteam-venv/bin/garak ]; then ln -sf /opt/redteam-venv/bin/garak /usr/local/bin/garak; fi; \
    sed -i 's/\r$//' /usr/local/bin/pyrit-cli; \
    chmod 0755 /usr/local/bin/pyrit-cli; \
    chmod -R a+rX /opt/redteam-venv

# 4. Cloud CSPM & Asset Graph (Prowler, ScoutSuite, Steampipe, Cartography)
RUN set -eux; \
    python3 -m venv /opt/prowler-venv; \
    /opt/prowler-venv/bin/pip install --no-cache-dir prowler || true; \
    if [ -x /opt/prowler-venv/bin/prowler ]; then ln -sf /opt/prowler-venv/bin/prowler /usr/local/bin/prowler; fi; \
    \
    python3 -m venv /opt/scout-venv; \
    /opt/scout-venv/bin/pip install --no-cache-dir scoutsuite; \
    ln -sf /opt/scout-venv/bin/scout /usr/local/bin/scout; \
    \
    python3 -m venv /opt/cartography-venv; \
    /opt/cartography-venv/bin/pip install --no-cache-dir cartography; \
    ln -sf /opt/cartography-venv/bin/cartography /usr/local/bin/cartography; \
    \
    mkdir -p /tmp/sp && curl -fsSL "https://github.com/turbot/steampipe/releases/download/v2.6.0/steampipe_linux_amd64.tar.gz" -o /tmp/sp/sp.tgz; \
    tar -xzf /tmp/sp/sp.tgz -C /tmp/sp; \
    cp /tmp/sp/steampipe /usr/local/bin/steampipe && chmod 0755 /usr/local/bin/steampipe && rm -rf /tmp/sp; \
    chmod -R a+rX /opt/prowler-venv /opt/scout-venv /opt/cartography-venv

USER 1000:1000
