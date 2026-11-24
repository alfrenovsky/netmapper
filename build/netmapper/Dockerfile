# syntax=docker/dockerfile:1

FROM python:3.13-slim

COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /usr/local/bin/

RUN rm -f /etc/apt/apt.conf.d/docker-clean \
    && echo 'Binary::apt::APT::Keep-Downloaded-Packages "true";' > /etc/apt/apt.conf.d/keep-cache

RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt,sharing=locked \
    apt-get update \
    && apt-get install -y --no-install-recommends snmp graphviz fonts-liberation ieee-data \
    && rm -rf /var/lib/apt/lists/*

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    NETMAPPER_DATA_DIR=/app/data \
    PATH="/app/.venv/bin:$PATH"

WORKDIR /app

COPY pyproject.toml ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --no-install-project

COPY src/ ./src/
COPY tests/ ./tests/
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync

ARG UID=1000
ARG GID=1000

RUN groupadd -g "${GID}" netmapper \
    && useradd -u "${UID}" -g "${GID}" -m netmapper \
    && mkdir -p /app/data \
    && chown -R netmapper:netmapper /app

USER netmapper

ENTRYPOINT ["netmapper"]
CMD ["--help"]
