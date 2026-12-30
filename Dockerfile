FROM python:3.13-slim-bookworm AS builder
ENV LANG=C.UTF-8
ENV LC_ALL=C.UTF-8
ENV PIP_NO_CACHE_DIR=off
ENV UV_COMPILE_BYTECODE=1
ENV UV_LINK_MODE=copy

WORKDIR /usr/src/netexec

RUN apt update && \
    apt install -y --no-install-recommends \
        libffi-dev \
        libxml2-dev \
        libxslt-dev \
        libssl-dev \
        openssl \
        autoconf \
        g++ \
        python3-dev \
        curl \
        git \
        unzip \
    && apt clean && rm -rf /var/lib/apt/lists/*

RUN curl https://sh.rustup.rs -sSf | bash -s -- -y --default-toolchain stable
ENV PATH="/root/.cargo/bin:${PATH}"

COPY --from=ghcr.io/astral-sh/uv:latest /uv /bin/uv
RUN git clone https://github.com/Pennyw0rth/NetExec.git . \
    && uv sync --frozen --no-dev --no-editable

FROM python:3.13-slim-bookworm

ENV LANG=C.UTF-8
ENV LC_ALL=C.UTF-8
ENV PIP_NO_CACHE_DIR=off
ENV PATH="/usr/src/netexec/.venv/bin:${PATH}"

WORKDIR /usr/src/netexec

COPY --from=builder /usr/src/netexec/.venv /usr/src/netexec/.venv

RUN apt update && \
    apt install -y --no-install-recommends \
        openssl \
    && apt clean && rm -rf /var/lib/apt/lists/*

ENTRYPOINT ["nxc"]
