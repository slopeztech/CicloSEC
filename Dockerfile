FROM python:3.12-slim

COPY --from=ghcr.io/astral-sh/uv:0.11.6 /uv /uvx /bin/
COPY --from=zricethezav/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f /usr/bin/gitleaks /usr/local/bin/gitleaks
COPY --from=hadolint/hadolint:v2.15.1@sha256:32dac94127fd60b7b7e3fbfc65e1383b9b5e25c9bfd7b8536de7a539fe68a12d /bin/hadolint /usr/local/bin/hadolint

WORKDIR /app

ENV UV_PROJECT_ENVIRONMENT=/opt/venv \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PATH="/opt/venv/bin:/opt/semgrep/bin:${PATH}"

COPY pyproject.toml uv.lock README.md ./
RUN uv sync --locked --no-install-project

COPY tools/semgrep/pyproject.toml tools/semgrep/uv.lock ./tools/semgrep/
RUN UV_PROJECT_ENVIRONMENT=/opt/semgrep uv sync --locked --project tools/semgrep

COPY manage.py ./
COPY src ./src
COPY scripts/install_scanners.py ./scripts/install_scanners.py
COPY config/ciclosec.yaml.example ./config/ciclosec.yaml.example

RUN apt-get update \
    && apt-get install --yes --no-install-recommends docker-cli nmap \
    && rm -rf /var/lib/apt/lists/* \
    && uv sync --locked \
    && uv run --no-sync python scripts/install_scanners.py \
    && groupadd --system ciclosec \
    && useradd --system --gid ciclosec --create-home --home-dir /home/ciclosec ciclosec \
    && usermod -aG 0 ciclosec

ENV HOME=/home/ciclosec
USER ciclosec
