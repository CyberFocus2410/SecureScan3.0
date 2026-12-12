# SecureScan 2.0 Static Worker Container
# Pinned scanner binaries, user-namespace bubblewrap sandbox, real RQ worker execution.
# Zero Docker-in-Docker, zero /var/run/docker.sock reliance (ADR-002, Step 2).

FROM python:3.11-slim-bookworm

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    DEBIAN_FRONTEND=noninteractive \
    SANDBOX_BACKEND=auto \
    SANDBOX_ALLOW_HOSTED_SUBPROCESS=false \
    SCANNER_NETWORK_POLICY_MODE=deny \
    SECURESCAN_PROCESS_ROLE=worker \
    ENVIRONMENT=production

WORKDIR /app

# 1. Base OS Packages & Bubblewrap
RUN apt-get update && apt-get install -y --no-install-recommends \
    bubblewrap \
    curl \
    git \
    tar \
    gzip \
    ca-certificates \
    nodejs \
    npm \
    && rm -rf /var/lib/apt/lists/*

# 3. Pinned Python Scanners and App Requirements
COPY backend/requirements.txt /app/requirements.txt
RUN pip install --upgrade pip && \
    pip install -r /app/requirements.txt && \
    pip install semgrep==1.102.0 bandit==1.8.0 pip-audit==2.7.3 checkov==3.2.355

# 4. Copy Application Source and Policies
COPY backend/ /app/
COPY policies/ /policies/
COPY tools.lock /app/tools.lock
RUN python scripts/install_tools.py --lock /app/tools.lock --destination /usr/local/bin

# 5. Non-root unprivileged execution user
RUN groupadd -g 1000 securescan && \
    useradd -u 1000 -g securescan -s /bin/bash -m securescan && \
    mkdir -p /tmp/worktrees /tmp/reports /tmp/evidence /var/securescan/worktrees /var/securescan/reports /var/securescan/evidence && \
    chown -R securescan:securescan /app /policies /tmp/worktrees /tmp/reports /tmp/evidence /var/securescan

USER securescan

# 6. Dedicated Isolated Worker Supervisor Entrypoint (WP-01)
CMD ["python", "-m", "app.workers.supervisor"]
