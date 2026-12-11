FROM python:3.12-slim-bookworm

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Install system dependencies for WeasyPrint, git, curl
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    git \
    libpango-1.0-0 \
    libpangoft2-1.0-0 \
    libharfbuzz0b \
    libffi-dev \
    shared-mime-info \
    && rm -rf /var/lib/apt/lists/*

COPY backend/requirements.txt .
RUN pip install --upgrade pip && pip install -r requirements.txt

COPY backend/ /app/
COPY policies/ /policies/

# Create non-root system user and shared runtime directories (UID/GID 1000 matches worker non-root group)
RUN groupadd -g 1000 securescan && \
    useradd -u 1000 -g securescan -s /bin/bash -m securescan && \
    mkdir -p /var/securescan/worktrees /var/securescan/reports /var/securescan/evidence && \
    chown -R securescan:securescan /app /policies /var/securescan

USER securescan

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
