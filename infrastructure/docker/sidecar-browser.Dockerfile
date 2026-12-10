# SecureScan 3.0 Headless Chromium Playwright DPDP Consent & Tracker Sidecar
# Tag: securescan-dast-browser:local

FROM mcr.microsoft.com/playwright/python:v1.49.1-noble

USER root

COPY infrastructure/docker/scripts/dpdp-playwright-audit /usr/local/bin/dpdp-playwright-audit
RUN set -eux; \
    python3 -m pip install --no-cache-dir --break-system-packages playwright==1.49.1 || pip install --no-cache-dir playwright==1.49.1; \
    sed -i 's/\r$//' /usr/local/bin/dpdp-playwright-audit; \
    chmod 0755 /usr/local/bin/dpdp-playwright-audit

USER 1000:1000
