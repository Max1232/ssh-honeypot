# Image for the safe-read runs: code that reads data/events/ or data/tty/ (attacker-controlled bytes).
# Start it only through scripts/analysis_run.sh, which adds the lock-down flags. Build (BuildKit, so the
# .dockerignore next to this file applies and data/ never enters the build context):
#   docker buildx build -f docker/analysis.Dockerfile -t hp-analysis --load .
# No code in the image: analysis/, pyproject.toml and the validation test files are mounted read-only at run time.
# pytest is pinned to the host's requirements-dev.txt version (tests/test_container.py checks), with its
# dependencies at the host's versions, for the validation exit test (docs/validation.md section 4).
# Limit: packages are pinned by version, not by hash.
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1 HP_SAFE_READ=1
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt && rm /tmp/requirements.txt
RUN pip install --no-cache-dir pytest==9.2.0 pluggy==1.7.0 iniconfig==2.3.1 packaging==26.3 Pygments==2.21.0
WORKDIR /app
