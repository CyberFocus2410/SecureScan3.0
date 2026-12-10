# SecureScan 3.0 Language & Compliance-as-Code Sidecar (Ruby Brakeman, Bundler-Audit, PHP Psalm, Cinc/InSpec)
# Tag: securescan-lang:local

FROM debian:bookworm-slim

USER root

RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        ruby-full build-essential git curl ca-certificates \
        php-cli php-xml php-mbstring php-curl php-zip; \
    gem install --no-document brakeman bundler-audit; \
    curl -fsSL "https://omnitruck.cinc.sh/install.sh" | bash -s -- -P cinc-auditor || gem install --no-document inspec-bin; \
    if [ ! -x /usr/local/bin/cinc-auditor ] && [ -x /usr/bin/cinc-auditor ]; then ln -sf /usr/bin/cinc-auditor /usr/local/bin/cinc-auditor; fi; \
    if [ ! -x /usr/local/bin/cinc-auditor ] && command -v inspec >/dev/null 2>&1; then \
        printf '#!/bin/sh\nCHEF_LICENSE=accept-no-persist exec inspec "$@"\n' > /usr/local/bin/cinc-auditor; \
        chmod 0755 /usr/local/bin/cinc-auditor; \
    fi; \
    curl -fsSL "https://github.com/vimeo/psalm/releases/download/7.35.0/psalm.phar" -o /usr/local/bin/psalm; \
    chmod 0755 /usr/local/bin/psalm; \
    apt-get purge -y --auto-remove build-essential; \
    rm -rf /var/lib/apt/lists/* /root/.gem /tmp/*

USER 1000:1000
