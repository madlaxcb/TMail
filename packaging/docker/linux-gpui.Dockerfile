FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        pkg-config \
        clang \
        lld \
        cmake \
        perl \
        ca-certificates \
        libvulkan-dev \
        mesa-vulkan-drivers \
        libwayland-dev \
        libxcb1-dev \
        libxcb-xkb-dev \
        libxcb-render0-dev \
        libxcb-shape0-dev \
        libxcb-shm0-dev \
        libxcb-xfixes0-dev \
        libx11-6 \
        libxcursor1 \
        libxi6 \
        libxrandr2 \
        libxkbcommon-dev \
        libxkbcommon-x11-dev \
        libfontconfig1-dev \
        libfreetype-dev \
        libdbus-1-dev \
        libasound2-dev \
        libzstd-dev \
        libssl-dev \
        libsqlite3-dev \
        xvfb \
        fonts-noto-cjk \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /work
