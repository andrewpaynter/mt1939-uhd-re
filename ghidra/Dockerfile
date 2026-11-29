# Ghidra headless, for fully decompiling the MediaTek optical-drive firmware images.
# Static analysis only. Built from the official NSA Ghidra release + Eclipse Temurin JDK.
FROM eclipse-temurin:25-jdk

ARG GHIDRA_URL=https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip
ARG GHIDRA_SHA256=

RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      unzip ca-certificates curl fontconfig libfreetype6 \
 && rm -rf /var/lib/apt/lists/*

RUN curl -fsSL -o /tmp/ghidra.zip "$GHIDRA_URL" \
 && if [ -n "$GHIDRA_SHA256" ]; then echo "$GHIDRA_SHA256  /tmp/ghidra.zip" | sha256sum -c -; fi \
 && unzip -q /tmp/ghidra.zip -d /opt \
 && mv /opt/ghidra_* /opt/ghidra \
 && rm /tmp/ghidra.zip

ENV GHIDRA_HOME=/opt/ghidra
# Give the decompiler plenty of heap; Ghidra's launch script reads MAXMEM.
ENV MAXMEM=12G
WORKDIR /work
