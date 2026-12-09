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

RUN set -eux; \
    curl -fsSL "https://github.com/anchore/grype/releases/download/v0.122.1/grype_0.122.1_linux_amd64.tar.gz" -o /tmp/grype.tar.gz; \
    tar -xzf /tmp/grype.tar.gz -C /usr/local/bin grype; \
    chmod 0755 /usr/local/bin/grype; \
    rm -f /tmp/grype.tar.gz; \
    \
    curl -fsSL "https://github.com/zizmorcore/zizmor/releases/download/v1.33.1/zizmor-x86_64-unknown-linux-gnu.tar.gz" -o /tmp/zizmor.tar.gz; \
    tar -xzf /tmp/zizmor.tar.gz -C /usr/local/bin zizmor; \
    chmod 0755 /usr/local/bin/zizmor; \
    rm -f /tmp/zizmor.tar.gz; \
    \
    curl -fsSL "https://github.com/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_linux_amd64.tar.gz" -o /tmp/actionlint.tar.gz; \
    tar -xzf /tmp/actionlint.tar.gz -C /usr/local/bin actionlint; \
    chmod 0755 /usr/local/bin/actionlint; \
    rm -f /tmp/actionlint.tar.gz; \
    \
    curl -fsSL "https://github.com/kubescape/kubescape/releases/download/v4.0.21/kubescape_4.0.21_linux_amd64" -o /usr/local/bin/kubescape; \
    chmod 0755 /usr/local/bin/kubescape; \
    \
    curl -fsSL "https://github.com/stackrox/kube-linter/releases/download/v0.8.3/kube-linter-linux.tar.gz" -o /tmp/kubelinter.tar.gz; \
    tar -xzf /tmp/kubelinter.tar.gz -C /usr/local/bin kube-linter; \
    chmod 0755 /usr/local/bin/kube-linter; \
    rm -f /tmp/kubelinter.tar.gz; \
    \
    curl -fsSL "https://github.com/open-policy-agent/conftest/releases/download/v0.71.1/conftest_0.71.1_Linux_x86_64.tar.gz" -o /tmp/conftest.tar.gz; \
    tar -xzf /tmp/conftest.tar.gz -C /usr/local/bin conftest; \
    chmod 0755 /usr/local/bin/conftest; \
    rm -f /tmp/conftest.tar.gz; \
    \
    curl -fsSL "https://github.com/securego/gosec/releases/download/v2.30.0/gosec_2.30.0_linux_amd64.tar.gz" -o /tmp/gosec.tar.gz; \
    tar -xzf /tmp/gosec.tar.gz -C /usr/local/bin gosec; \
    chmod 0755 /usr/local/bin/gosec; \
    rm -f /tmp/gosec.tar.gz; \
    \
    curl -fsSL "https://github.com/projectdiscovery/katana/releases/download/v1.9.0/katana_1.9.0_linux_amd64.zip" -o /tmp/katana.zip; \
    python3 -c "import zipfile; zipfile.ZipFile('/tmp/katana.zip').extract('katana', '/usr/local/bin')"; \
    chmod 0755 /usr/local/bin/katana; \
    rm -f /tmp/katana.zip; \
    \
    git clone --depth=1 https://github.com/drwetter/testssl.sh.git /opt/testssl; \
    chmod -R a+rX /opt/testssl; \
    ln -sf /opt/testssl/testssl.sh /usr/local/bin/testssl.sh; \
    \
    python3 -m venv /opt/tools-venv; \
    /opt/tools-venv/bin/pip install --no-cache-dir pip-audit==2.7.3 sqlfluff==3.3.0; \
    ln -sf /opt/tools-venv/bin/pip-audit /usr/local/bin/pip-audit; \
    ln -sf /opt/tools-venv/bin/sqlfluff /usr/local/bin/sqlfluff; \
    \
    python3 -m venv /opt/checkov-venv; \
    /opt/checkov-venv/bin/pip install --no-cache-dir checkov==3.2.355; \
    ln -sf /opt/checkov-venv/bin/checkov /usr/local/bin/checkov

USER 1000:1000
