# SecureScan 3.0 Heavy Enterprise SAST, JVM, CPG & License Sidecar
# Tag: securescan-sast-heavy:local (CodeQL, SpotBugs+FindSecBugs, Joern, OWASP Dependency-Check, ScanCode)

FROM python:3.11-slim-bookworm

USER root

RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends openjdk-17-jre-headless curl ca-certificates unzip tar gzip git; \
    rm -rf /var/lib/apt/lists/*

# 1. SpotBugs 4.10.5 + FindSecBugs 1.13.0
RUN set -eux; \
    mkdir -p /opt/spotbugs; \
    curl -fsSL "https://github.com/spotbugs/spotbugs/releases/download/4.10.5/spotbugs-4.10.5.tgz" -o /tmp/sb.tgz; \
    tar -xzf /tmp/sb.tgz -C /opt/spotbugs --strip-components=1; \
    rm -f /tmp/sb.tgz; \
    curl -fsSL "https://repo1.maven.org/maven2/com/h3xstream/findsecbugs/findsecbugs-plugin/1.13.0/findsecbugs-plugin-1.13.0.jar" \
        -o /opt/spotbugs/plugin/findsecbugs-plugin.jar; \
    chmod 0755 /opt/spotbugs/bin/spotbugs; \
    ln -sf /opt/spotbugs/bin/spotbugs /usr/local/bin/spotbugs; \
    chmod -R a+rX /opt/spotbugs

# 2. OWASP Dependency-Check 12.1.0 + Joern CPG 4.0.706
RUN set -eux; \
    curl -fsSL "https://github.com/jeremylong/DependencyCheck/releases/download/v12.1.0/dependency-check-12.1.0-release.zip" -o /tmp/dc.zip; \
    unzip -q /tmp/dc.zip -d /opt; \
    rm -f /tmp/dc.zip; \
    chmod 0755 /opt/dependency-check/bin/dependency-check.sh; \
    ln -sf /opt/dependency-check/bin/dependency-check.sh /usr/local/bin/dependency-check; \
    \
    curl -fsSL "https://github.com/joernio/joern/releases/download/v4.0.706/joern-cli-linux-x86_64.zip" -o /tmp/joern.zip; \
    unzip -q /tmp/joern.zip -d /opt; \
    rm -f /tmp/joern.zip; \
    chmod +x /opt/joern-cli/joern* /opt/joern-cli/c2cpg.sh || true; \
    ln -sf /opt/joern-cli/joern-parse /usr/local/bin/joern-parse; \
    ln -sf /opt/joern-cli/joern /usr/local/bin/joern; \
    chmod -R a+rX /opt/dependency-check /opt/joern-cli

# 3. GitHub CodeQL CLI 2.27.6 + AboutCode ScanCode Toolkit Mini
RUN set -eux; \
    curl -fsSL "https://github.com/github/codeql-cli-binaries/releases/download/v2.27.6/codeql-linux64.zip" -o /tmp/codeql.zip; \
    unzip -q /tmp/codeql.zip -d /opt; \
    rm -f /tmp/codeql.zip; \
    chmod 0755 /opt/codeql/codeql; \
    ln -sf /opt/codeql/codeql /usr/local/bin/codeql; \
    \
    python3 -m venv /opt/scancode-venv; \
    /opt/scancode-venv/bin/pip install --no-cache-dir scancode-toolkit-mini; \
    ln -sf /opt/scancode-venv/bin/scancode /usr/local/bin/scancode; \
    chmod -R a+rX /opt/codeql /opt/scancode-venv

# Runtime shared library required by ScanCode typecode-libmagic (WP-02A BLOCKER-02)
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends libmagic1; \
    rm -rf /var/lib/apt/lists/*

USER 1000:1000
