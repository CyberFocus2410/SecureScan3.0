# SecureScan 3.0 Operational Sidecar (IaC Heavy + Container Image/Host + Defensive DAST Heavy)
# Tags: securescan-iac-heavy:local, securescan-image:local, securescan-dast-heavy:local

FROM checkmarx/kics:latest AS kics_src

FROM python:3.11-slim-bookworm

USER root

RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends curl ca-certificates tar gzip unzip lynis procps; \
    rm -rf /var/lib/apt/lists/*

# 1. Checkmarx KICS binary + official Rego queries
COPY --from=kics_src /app/bin/kics /usr/local/bin/kics
COPY --from=kics_src /app/bin/assets /opt/kics/assets
RUN chmod 0755 /usr/local/bin/kics && chmod -R a+rX /opt/kics

# 2. Kyverno, Falcoctl, Dockle, Dive, Osquery, Feroxbuster
RUN set -eux; \
    install_tar() { \
        url="$1"; pat="$2"; dest="/usr/local/bin/$3"; \
        rm -rf /tmp/ext && mkdir -p /tmp/ext; \
        curl -fsSL "$url" -o /tmp/ext/pkg.tgz; \
        tar -xzf /tmp/ext/pkg.tgz -C /tmp/ext; \
        found="$(find /tmp/ext -type f -name "$pat" | head -n 1)"; \
        test -n "$found"; \
        cp "$found" "$dest" && chmod 0755 "$dest"; \
        rm -rf /tmp/ext; \
    }; \
    install_tar "https://github.com/kyverno/kyverno/releases/download/v1.20.0/kyverno-cli_v1.20.0_linux_x86_64.tar.gz" "kyverno" "kyverno"; \
    install_tar "https://github.com/falcosecurity/falcoctl/releases/download/v0.14.3/falcoctl_0.14.3_linux_amd64.tar.gz" "falcoctl" "falcoctl"; \
    install_tar "https://github.com/goodwithtech/dockle/releases/download/v0.4.15/dockle_0.4.15_Linux-64bit.tar.gz" "dockle" "dockle"; \
    install_tar "https://github.com/wagoodman/dive/releases/download/v0.13.1/dive_0.13.1_linux_amd64.tar.gz" "dive" "dive"; \
    install_tar "https://github.com/epi052/feroxbuster/releases/download/v2.14.0/x86_64-linux-feroxbuster.tar.gz" "feroxbuster" "feroxbuster"; \
    \
    curl -fsSL "https://github.com/osquery/osquery/releases/download/5.24.1/osquery_5.24.1-1.linux_amd64.deb" -o /tmp/osquery.deb; \
    dpkg -i /tmp/osquery.deb || apt-get install -f -y; \
    rm -f /tmp/osquery.deb; \
    if [ ! -x /usr/bin/osqueryi ] && [ -x /opt/osquery/bin/osqueryd ]; then ln -sf /opt/osquery/bin/osqueryd /usr/local/bin/osqueryi; fi

# 3. RESTler OpenAPI stateful checker + Kyverno PSS policies + defensive wordlists
COPY infrastructure/docker/scripts/restler /usr/local/bin/restler
COPY infrastructure/docker/rego/kyverno-pss.yaml /opt/kyverno-policies/pss-baseline.yaml
COPY infrastructure/docker/rego/defensive-paths.txt /opt/securescan-wordlists/defensive-paths.txt
RUN set -eux; \
    pip install --no-cache-dir requests pyyaml; \
    sed -i 's/\r$//' /usr/local/bin/restler /opt/securescan-wordlists/defensive-paths.txt; \
    chmod 0755 /usr/local/bin/restler; \
    chmod -R a+rX /opt/kyverno-policies /opt/securescan-wordlists

USER 1000:1000
