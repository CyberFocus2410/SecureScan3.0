# SecureScan 3.0 Sandbox Wave 1 & Wave 2 Core Layer
# Layers Wave 1 static + Wave 2 lightweight DAST/TLS/DNS + Wave 4 CLI tools onto securescan-012b-static:local

FROM golang:1.23-bookworm AS gobuild
RUN CGO_ENABLED=0 GOBIN=/out go install golang.org/x/vuln/cmd/govulncheck@v1.1.4

FROM securescan-012b-static:local

USER root

# 1. System packages (cppcheck, dnsutils) + Go runtime for govulncheck source mode
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends cppcheck dnsutils ca-certificates; \
    rm -rf /var/lib/apt/lists/*

COPY --from=gobuild /usr/local/go /usr/local/go
COPY --from=gobuild /out/govulncheck /usr/local/bin/govulncheck
RUN ln -sf /usr/local/go/bin/go /usr/local/bin/go && chmod 0755 /usr/local/bin/govulncheck

# 2. Static release binaries (Wave 1, Wave 2, Wave 4)
RUN set -eux; \
    install_tar_bin() { \
        url="$1"; pattern="$2"; dest="/usr/local/bin/$3"; \
        rm -rf /tmp/ext && mkdir -p /tmp/ext; \
        curl -fsSL "$url" -o /tmp/ext/pkg.tgz; \
        tar -xzf /tmp/ext/pkg.tgz -C /tmp/ext; \
        found="$(find /tmp/ext -type f -name "$pattern" ! -name "*.json" ! -name "*.md" ! -name "*.txt" | head -n 1)"; \
        test -n "$found"; \
        cp "$found" "$dest"; \
        chmod 0755 "$dest"; \
        rm -rf /tmp/ext; \
    }; \
    install_tar_bin "https://github.com/Bearer/bearer/releases/download/v2.1.3/bearer_2.1.3_linux_amd64.tar.gz" "bearer" "bearer"; \
    install_tar_bin "https://github.com/mongodb/kingfisher/releases/download/v2.22.0/kingfisher-linux-x64.tgz" "kingfisher" "kingfisher"; \
    install_tar_bin "https://github.com/rustsec/rustsec/releases/download/cargo-audit/v0.23.0/cargo-audit-x86_64-unknown-linux-musl-v0.23.0.tgz" "cargo-audit" "cargo-audit"; \
    install_tar_bin "https://github.com/bomctl/bomctl/releases/download/v0.4.3/bomctl_0.4.3_linux_amd64.tar.gz" "bomctl" "bomctl"; \
    install_tar_bin "https://github.com/tenable/terrascan/releases/download/v1.19.9/terrascan_1.19.9_Linux_x86_64.tar.gz" "terrascan" "terrascan"; \
    install_tar_bin "https://github.com/FairwindsOps/polaris/releases/download/v10.2.8/polaris_10.2.8_linux_amd64.tar.gz" "polaris" "polaris"; \
    install_tar_bin "https://github.com/FairwindsOps/pluto/releases/download/v5.24.7/pluto_5.24.7_linux_amd64.tar.gz" "pluto" "pluto"; \
    install_tar_bin "https://github.com/suzuki-shunsuke/pinact/releases/download/v5.0.2/pinact_linux_amd64.tar.gz" "pinact" "pinact"; \
    install_tar_bin "https://github.com/rverton/webanalyze/releases/download/v0.4.6/webanalyze_Linux_x86_64.tar.gz" "webanalyze" "webanalyze"; \
    install_tar_bin "https://github.com/ossf/scorecard/releases/download/v5.7.0/scorecard_5.7.0_linux_amd64.tar.gz" "scorecard*" "scorecard"; \
    \
    curl -fsSL "https://github.com/thoughtworks/talisman/releases/download/v1.37.0/talisman_linux_amd64" -o /usr/local/bin/talisman; \
    chmod 0755 /usr/local/bin/talisman; \
    curl -fsSL "https://github.com/sigstore/cosign/releases/download/v3.1.6/cosign-linux-amd64" -o /usr/local/bin/cosign; \
    chmod 0755 /usr/local/bin/cosign; \
    curl -fsSL "https://github.com/aquasecurity/tfsec/releases/download/v1.28.14/tfsec-linux-amd64" -o /usr/local/bin/tfsec; \
    chmod 0755 /usr/local/bin/tfsec; \
    curl -fsSL "https://github.com/checkmake/checkmake/releases/download/v0.3.2/checkmake-v0.3.2.linux.amd64" -o /usr/local/bin/checkmake; \
    chmod 0755 /usr/local/bin/checkmake

# 3. Webanalyze technology database & OPA Conftest Rego policies
COPY infrastructure/docker/rego /opt/securescan-rego
RUN set -eux; \
    mkdir -p /opt/webanalyze; \
    (cd /opt/webanalyze && /usr/local/bin/webanalyze -update || true); \
    chmod -R a+rX /opt/webanalyze /opt/securescan-rego

# 4. Python CLI tool virtual environments (isolated to avoid dependency clashes)
RUN set -eux; \
    python3 -m venv /opt/wave1-venv; \
    /opt/wave1-venv/bin/pip install --no-cache-dir \
        ruff \
        detect-secrets \
        whispers \
        picklescan \
        flawfinder \
        pip-licenses \
        checkdmarc \
        dnspython \
        sslyze \
        arjun \
        requests \
        simplejson; \
    for b in ruff detect-secrets whispers picklescan flawfinder pip-licenses checkdmarc sslyze arjun; do \
        ln -sf "/opt/wave1-venv/bin/$b" "/usr/local/bin/$b"; \
    done; \
    \
    git clone --depth=1 https://github.com/dolevf/graphql-cop.git /opt/graphql-cop; \
    if [ -f /opt/graphql-cop/requirements.txt ]; then /opt/wave1-venv/bin/pip install --no-cache-dir -r /opt/graphql-cop/requirements.txt || true; fi; \
    printf '#!/bin/sh\nexec /opt/wave1-venv/bin/python /opt/graphql-cop/graphql-cop.py "$@"\n' > /usr/local/bin/graphql-cop; \
    chmod 0755 /usr/local/bin/graphql-cop; \
    chmod -R a+rX /opt/graphql-cop /opt/wave1-venv

RUN set -eux; \
    python3 -m venv /opt/schemathesis-venv; \
    /opt/schemathesis-venv/bin/pip install --no-cache-dir schemathesis; \
    ln -sf /opt/schemathesis-venv/bin/schemathesis /usr/local/bin/schemathesis; \
    \
    python3 -m venv /opt/guarddog-venv; \
    /opt/guarddog-venv/bin/pip install --no-cache-dir guarddog; \
    ln -sf /opt/guarddog-venv/bin/guarddog /usr/local/bin/guarddog; \
    \
    python3 -m venv /opt/ggshield-venv; \
    /opt/ggshield-venv/bin/pip install --no-cache-dir ggshield; \
    ln -sf /opt/ggshield-venv/bin/ggshield /usr/local/bin/ggshield; \
    \
    python3 -m venv /opt/cryptolyzer-venv; \
    /opt/cryptolyzer-venv/bin/pip install --no-cache-dir cryptolyzer; \
    for cb in cryptolyze cryptolyzer; do \
        if [ -x "/opt/cryptolyzer-venv/bin/$cb" ]; then ln -sf "/opt/cryptolyzer-venv/bin/$cb" /usr/local/bin/cryptolyze; fi; \
    done; \
    chmod -R a+rX /opt/schemathesis-venv /opt/guarddog-venv /opt/ggshield-venv /opt/cryptolyzer-venv

# 5. Node security tools (ESLint security isolated config, Yarn, Socket CLI)
RUN set -eux; \
    mkdir -p /opt/eslint-sec; \
    cd /opt/eslint-sec; \
    npm init -y; \
    npm install --no-audit --no-fund \
        typescript@5.4.5 \
        eslint@8.57.1 \
        eslint-plugin-security@2.1.1 \
        eslint-plugin-no-unsanitized@4.0.2 \
        @typescript-eslint/parser@7.18.0; \
    printf '{\n  "root": true,\n  "parser": "@typescript-eslint/parser",\n  "parserOptions": {"ecmaVersion": "latest", "sourceType": "module", "ecmaFeatures": {"jsx": true}},\n  "plugins": ["security", "no-unsanitized"],\n  "rules": {\n    "security/detect-eval-with-expression": "error",\n    "security/detect-child-process": "warn",\n    "security/detect-non-literal-regexp": "warn",\n    "security/detect-unsafe-regex": "error",\n    "security/detect-buffer-noassert": "error",\n    "security/detect-disable-mustache-escape": "error",\n    "security/detect-no-csrf-before-method-override": "error",\n    "security/detect-object-injection": "warn",\n    "security/detect-possible-timing-attacks": "warn",\n    "security/detect-pseudoRandomBytes": "warn",\n    "no-unsanitized/method": "error",\n    "no-unsanitized/property": "error"\n  }\n}\n' > /opt/eslint-sec/eslintrc.security.json; \
    printf '#!/bin/sh\nNODE_PATH=/opt/eslint-sec/node_modules exec /opt/eslint-sec/node_modules/.bin/eslint "$@"\n' > /usr/local/bin/eslint; \
    chmod 0755 /usr/local/bin/eslint; \
    npm install -g --no-audit --no-fund yarn@1.22.22 @socketsecurity/cli || npm install -g --no-audit --no-fund yarn@1.22.22; \
    npm cache clean --force; \
    chmod -R a+rX /opt/eslint-sec

# 6. Pre-initialize offline policy packs for Terrascan (never hit GitHub at scan runtime)
RUN set -eux; \
    mkdir -p /opt/terrascan; \
    HOME=/opt/terrascan /usr/local/bin/terrascan init; \
    chmod -R a+rX /opt/terrascan

USER 1000:1000
