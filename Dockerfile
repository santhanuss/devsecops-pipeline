# Intentionally Vulnerable Dockerfile for Testing

# ISSUE 1: Using 'latest' tag (non-deterministic builds)
FROM python:3.11-slim

# ISSUE 2: Running as root (no USER directive)
# ISSUE 3: No HEALTHCHECK instruction

# ISSUE 4: Exposing unnecessary ports
EXPOSE 22 3306 5432 8080

# ISSUE 5: Installing packages without version pinning
RUN apt-get update && apt-get install -y \
    curl \
    wget \
    vim \
    netcat-openbsd

# ISSUE 6: Not cleaning up apt cache (bloats image)
# Missing: && rm -rf /var/lib/apt/lists/*

# ISSUE 7: Installing Python packages without pinning versions
COPY requirements.txt .
RUN pip install -r requirements.txt

# ISSUE 8: Copying files as root without --chown
COPY . /app

WORKDIR /app

# ISSUE 9: Hardcoded secret in environment variable
ENV DATABASE_PASSWORD=SuperSecret123!

# ISSUE 10: Using shell form for CMD (not exec form)

# Auto-added: Non-root user for security
RUN groupadd -r appuser && useradd -r -g appuser appuser
USER appuser:appuser
CMD python vulnerable_app.py
