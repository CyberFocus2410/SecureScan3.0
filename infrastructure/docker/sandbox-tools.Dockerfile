# SecureScan 3.0 Sandbox Image Upgrade
# Layers pinned real scanner binaries onto securescan-012b-static:local:
# osv-scanner 1.9.2, trivy 0.77.0, syft 1.57.2, hadolint 2.16.1, nuclei 3.11.1, httpx 1.13.1

FROM securescan-012b-static:local

USER root

RUN set -eux; \
    curl -fsSL "https://github.com/google/osv-scanner/releases/download/v1.9.2/osv-scanner_linux_amd64" -o /usr/local/bin/osv-scanner; \
    chmod 0755 /usr/local/bin/osv-scanner; \
    \
    curl -fsSL "https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz" -o /tmp/trivy.tar.gz; \
    tar -xzf /tmp/trivy.tar.gz -C /usr/local/bin trivy; \
    chmod 0755 /usr/local/bin/trivy; \
    rm -f /tmp/trivy.tar.gz; \
    \
    curl -fsSL "https://github.com/anchore/syft/releases/download/v1.57.2/syft_1.57.2_linux_amd64.tar.gz" -o /tmp/syft.tar.gz; \
    tar -xzf /tmp/syft.tar.gz -C /usr/local/bin syft; \
    chmod 0755 /usr/local/bin/syft; \
    rm -f /tmp/syft.tar.gz; \
    \
    curl -fsSL "https://github.com/hadolint/hadolint/releases/download/v2.16.1/hadolint-linux-x86_64" -o /usr/local/bin/hadolint; \
    chmod 0755 /usr/local/bin/hadolint; \
    \
    curl -fsSL "https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_linux_amd64.zip" -o /tmp/nuclei.zip; \
    python3 -c "import zipfile; zipfile.ZipFile('/tmp/nuclei.zip').extract('nuclei', '/usr/local/bin')"; \
    chmod 0755 /usr/local/bin/nuclei; \
    rm -f /tmp/nuclei.zip; \
    \
    curl -fsSL "https://github.com/projectdiscovery/httpx/releases/download/v1.13.1/httpx_1.13.1_linux_amd64.zip" -o /tmp/httpx.zip; \
    python3 -c "import zipfile; zipfile.ZipFile('/tmp/httpx.zip').extract('httpx', '/usr/local/bin')"; \
    chmod 0755 /usr/local/bin/httpx; \
    rm -f /tmp/httpx.zip; \
    \
    mkdir -p /opt/nuclei-templates; \
    nuclei -update-templates -ud /opt/nuclei-templates; \
    chmod -R a+rX /opt/nuclei-templates

USER 1000:1000
