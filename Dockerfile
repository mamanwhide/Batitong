# syntax=docker/dockerfile:1.7
# ============================================================
# STAGE 1 — BUILDER
# ============================================================
# Pinned to the 1.27.x line (not 1.26): several `go install <mod>@latest` calls
# in setup.sh track upstream HEAD with no version lock (e.g. projectdiscovery
# httpx, katana). Upstream has since bumped their go.mod `go` directive past
# 1.26 (httpx v1.13.1 requires >=1.27.4), and GOTOOLCHAIN=local deliberately
# forbids silently fetching a newer toolchain mid-build -- so a Go version here
# older than whatever `@latest` currently requires fails deterministically
# (confirmed via reproduction: "requires go >= 1.27.4 (running go 1.26.12;
# GOTOOLCHAIN=local)"), not from a transient network issue on the other host.
FROM golang:1.27-bookworm AS builder

ENV DEBIAN_FRONTEND=noninteractive \
    GOTOOLCHAIN=local \
    GO111MODULE=on \
    GOWORK=off \
    GOPROXY=https://proxy.golang.org,direct \
    GOSUMDB=sum.golang.org \
    OUT=/out

WORKDIR /build

# ------------------------------------------------------------
# Build dependencies
# ------------------------------------------------------------
RUN printf 'Acquire::ForceIPv4 "true";\nAcquire::Retries "5";\n' > /etc/apt/apt.conf.d/99net-resilient \
 && apt-get update && apt-get install -y --no-install-recommends \
    build-essential curl git unzip ca-certificates pkg-config \
    autoconf automake libtool make file \
    libssl-dev zlib1g-dev libnghttp2-dev libidn2-0-dev libpsl-dev \
    libkrb5-dev libssh2-1-dev \
    libreadline-dev libyaml-dev libffi-dev libbz2-dev libsqlite3-dev \
    liblzma-dev libgdbm-dev libnss3-dev libncurses-dev uuid-dev \
 && rm -rf /var/lib/apt/lists/*

# ------------------------------------------------------------
# libcurl custom
# ------------------------------------------------------------
RUN set -eux; \
    CURL_VER="$(curl -fsSL https://curl.se/download/ \
      | grep -Eo 'curl-[0-9]+\.[0-9]+\.[0-9]+\.tar\.xz' \
      | head -n1 | sed 's/curl-//;s/\.tar\.xz//')"; \
    curl -fsSL https://curl.se/download/curl-${CURL_VER}.tar.xz -o curl.tar.xz; \
    tar -xf curl.tar.xz; cd curl-${CURL_VER}; \
    ./configure --prefix=${OUT}/curl \
        --with-openssl \
        --with-nghttp2 \
        --enable-http --enable-ftp --enable-file --enable-tls-srp \
        --disable-static; \
    make -j$(nproc); make install; \
    ${OUT}/curl/bin/curl --version

ENV PKG_CONFIG_PATH=${OUT}/curl/lib/pkgconfig

# ------------------------------------------------------------
# Go tools
#
# Cache-mount /go/pkg/mod and /root/.cache/go-build: setup.sh chains 15+
# sequential `go install <mod>@latest` calls in ONE RUN layer, so a single
# transient failure anywhere in that chain (observed in practice: a Go
# proxy/GCS blob download reset mid-transfer, a sum.golang.org checksum
# lookup hiccup) previously forced a FULL re-download of every module for
# every tool from zero on the next build attempt -- a 20-30+ minute
# cold-cache layer with no partial-progress memory. These BuildKit cache
# mounts persist the downloaded/built module cache ACROSS build attempts
# (and across --no-cache rebuilds, since cache-mount content lives outside
# the regular layer cache), so retrying after a transient failure only
# re-fetches what genuinely wasn't completed, not the whole chain. Verified
# empirically: a katana install that failed on a sum.golang.org IPv6 blip
# completed in ~81s on retry (vs. several minutes cold) once httpx's shared
# dependency tree was already warm in the mount.
# ------------------------------------------------------------
COPY setup.sh .
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    chmod +x setup.sh \
 && sed -i -E 's/(apt( |-)?get install -y[^#\n]*)\s+(golang(-go|-doc|-src)?)/\1/g' setup.sh \
 && bash -x setup.sh

# ------------------------------------------------------------
# Nuclei templates
# ------------------------------------------------------------
RUN install -d ${OUT}/nuclei-templates \
 && nuclei -silent -update-templates -ut ${OUT}/nuclei-templates || true

# ------------------------------------------------------------
# Ruby 
# ------------------------------------------------------------
ARG RUBY_PREFIX=/opt/batitong/ruby
ARG RUBY_VERSION=3.3.5

RUN git clone https://github.com/rbenv/ruby-build.git /tmp/ruby-build \
 && /tmp/ruby-build/install.sh \
 && ruby-build ${RUBY_VERSION} ${RUBY_PREFIX} \
 && rm -rf /tmp/ruby-build

# Ruby tools
COPY setup_ruby.sh /setup_ruby.sh
RUN chmod +x /setup_ruby.sh && /setup_ruby.sh

# ------------------------------------------------------------
# Python custom
# ------------------------------------------------------------
ARG PY_VER=3.12.6
ARG PY_PREFIX=/opt/batitong/python
RUN curl -fsSL https://www.python.org/ftp/python/${PY_VER}/Python-${PY_VER}.tgz -o python.tgz \
 && tar -xzf python.tgz \
 && cd Python-${PY_VER} \
 && ./configure --prefix=${PY_PREFIX} --enable-optimizations --with-ensurepip=install \
 && make -j$(nproc) && make install

# ------------------------------------------------------------
# Rust
# ------------------------------------------------------------
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable \
 && . "$HOME/.cargo/env"
ENV PATH="/root/.cargo/bin:${PATH}"

# ------------------------------------------------------------
# Python tooling
# ------------------------------------------------------------
ENV PIP_DEFAULT_TIMEOUT=300 \
    PIP_RETRIES=5 \
    PIP_NO_CACHE_DIR=1

COPY setup_py.sh /setup_py.sh
RUN chmod +x /setup_py.sh && /setup_py.sh

# ------------------------------------------------------------
# SecLists — sparse: only the files actually used by agents
# ------------------------------------------------------------
RUN install -d \
      ${OUT}/seclists/Discovery/Web-Content \
      ${OUT}/seclists/Passwords \
      ${OUT}/seclists/Fuzzing \
      ${OUT}/seclists/Discovery/DNS \
 && BASE="https://raw.githubusercontent.com/danielmiessler/SecLists/master" \
 && curl -fsSL --retry 3 "${BASE}/Discovery/Web-Content/common.txt" \
      -o ${OUT}/seclists/Discovery/Web-Content/common.txt \
 && curl -fsSL --retry 3 "${BASE}/Discovery/Web-Content/big.txt" \
      -o ${OUT}/seclists/Discovery/Web-Content/big.txt \
 && curl -fsSL --retry 3 "${BASE}/Discovery/Web-Content/raft-medium-words.txt" \
      -o ${OUT}/seclists/Discovery/Web-Content/raft-medium-words.txt \
 && curl -fsSL --retry 3 "${BASE}/Discovery/Web-Content/DirBuster-2007_directory-list-2.3-medium.txt" \
      -o ${OUT}/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt \
 && curl -fsSL --retry 3 "${BASE}/Discovery/DNS/subdomains-top1million-5000.txt" \
      -o ${OUT}/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
 && curl -fsSL --retry 3 "${BASE}/Fuzzing/fuzz-Bo0oM.txt" \
      -o ${OUT}/seclists/Fuzzing/fuzz-Bo0oM.txt

# ============================================================
# STAGE 2 — Runtime (CPU OpenCL via pocl)
# ============================================================
FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive \
    DM_HOME=/opt/batitong

# ------------------------------------------------------------
# Runtime OS dependencies
# ------------------------------------------------------------
RUN printf 'Acquire::ForceIPv4 "true";\nAcquire::Retries "5";\n' > /etc/apt/apt.conf.d/99net-resilient \
 && apt-get update -o Acquire::Retries=3 \
 && apt-get install -y --no-install-recommends \
    # base runtime
    ca-certificates tzdata bash dnsutils ldap-utils jq curl git \
    \
    # libs runtime générales
    libssl3 zlib1g libnghttp2-14 libidn2-0 libpsl5 \
    libkrb5-3 libssh2-1 libyaml-0-2 libreadline8 \
    libffi8 libgmp10 libncursesw6 libpcap0.8 \
    hydra snmp openssh-client inotify-tools \
    socat ncat \
    \
    # requis pour pip / wheels
    build-essential pkg-config libffi-dev libssl-dev \
    \
    # dépendances Chromium / Playwright
    libnss3 \
    libatk1.0-0 \
    libatk-bridge2.0-0 \
    libx11-xcb1 \
    libxcomposite1 \
    libxdamage1 \
    libxrandr2 \
    libgbm1 \
    libasound2 \
    libpangocairo-1.0-0 \
    libgtk-3-0 \
    \
    # OpenCL loader
    ocl-icd-libopencl1 \
    opencl-headers \
    \
    # CPU OpenCL backend (fallback)
    pocl-opencl-icd \
    \
    # tools
    clinfo \
    wget \
    xz-utils \
    p7zip-full \
 && rm -rf /var/lib/apt/lists/*

# ------------------------------------------------------------
# Install official hashcat (CUDA enabled build)
# ------------------------------------------------------------
RUN wget https://hashcat.net/files/hashcat-6.2.6.7z \
 && 7z x hashcat-6.2.6.7z \
 && mv hashcat-6.2.6 /opt/hashcat \
 && ln -sf /opt/hashcat/hashcat.bin /usr/local/bin/hashcat \
 && rm hashcat-6.2.6.7z

# ------------------------------------------------------------
# Weaponization tooling — Java deserialization (ysoserial) + JBoss (jexboss).
# These are targeted exploitation weapons (NOT noisy scanners): they let the
# orchestrator convert an "outdated Java/JBoss server" SIGNAL into an actual RCE
# attempt instead of a bare version-disclosure. Baked at build time so no runtime
# install is ever needed.
# ------------------------------------------------------------
RUN apt-get update -o Acquire::Retries=3 \
 && apt-get install -y --no-install-recommends default-jre-headless python3 python3-venv \
 && rm -rf /var/lib/apt/lists/* \
 && install -d /opt/tools \
 # ysoserial — canonical Java deserialization gadget generator
 && wget -q -O /opt/tools/ysoserial.jar \
      https://github.com/frohoff/ysoserial/releases/download/v0.0.6/ysoserial-all.jar \
 && printf '#!/usr/bin/env bash\nexec java -jar /opt/tools/ysoserial.jar "$@"\n' \
      > /usr/local/bin/ysoserial \
 && chmod +x /usr/local/bin/ysoserial \
 # jexboss — JBoss / Java deserialization exploitation automation (best-effort)
 && ( git clone --depth 1 https://github.com/joaomatosf/jexboss.git /opt/tools/jexboss \
      && python3 -m venv /opt/tools/jexboss/.venv \
      && /opt/tools/jexboss/.venv/bin/pip install --no-cache-dir -U pip \
      && /opt/tools/jexboss/.venv/bin/pip install --no-cache-dir -r /opt/tools/jexboss/requires.txt \
      && printf '#!/usr/bin/env bash\ncd /opt/tools/jexboss\nexec /opt/tools/jexboss/.venv/bin/python jexboss.py "$@"\n' \
           > /usr/local/bin/jexboss \
      && chmod +x /usr/local/bin/jexboss ) \
    || echo "[weaponization] jexboss install skipped (non-fatal)"

# ------------------------------------------------------------
# Node.js + Playwright (stable project install)
# ------------------------------------------------------------
WORKDIR /opt/batitong

RUN curl -fsSL https://deb.nodesource.com/setup_20.x | bash - \
 && apt-get install -y --no-install-recommends nodejs \
 && npm init -y \
 && npm install playwright \
 && npm cache clean --force

# `npx playwright install chromium` downloads ~300MB (chromium + chromium-headless-shell
# + ffmpeg) directly from storage.googleapis.com, bypassing npm's own cache entirely --
# a connection reset/timeout here (observed in practice: "timed out after 30000ms",
# repeated across Playwright's own 5 built-in attempts with NO backoff between them,
# ~215s total before giving up) kills this whole RUN layer with no persisted progress.
# Fix, mirroring the Go-tools resilience pattern above:
#   1. PLAYWRIGHT_DOWNLOAD_CONNECTION_TIMEOUT=60000 doubles the per-attempt socket
#      timeout (default: 30000ms, hardcoded as NET_DEFAULT_TIMEOUT in playwright-core)
#      to tolerate a genuinely slow link, not just a dead one.
#   2. An outer retry loop with REAL progressive backoff (10/20/30/40s) wraps
#      Playwright's own internal 5x/30s-timeout/no-backoff retries, giving a
#      transient multi-minute network blip a real chance to clear.
#   3. The download target is a cache mount (survives failed layers AND retries,
#      unlike the final image layer) -- but the ACTUAL installed browser must live
#      at the real (non-cache-mount) PLAYWRIGHT_BROWSERS_PATH to be committed into
#      the image, so download to the cache mount, then `cp -a` the completed,
#      Playwright-verified browser out to the real path within the SAME RUN.
# Verified empirically (2026-12-18): a retry after a transient failure, with the
# cache mount warm, completed in ~19s instead of 87-741s, because Playwright's own
# installer detects the already-downloaded+verified revision and skips re-fetching
# entirely once it finds it at the real (non-mount) PLAYWRIGHT_BROWSERS_PATH.
RUN --mount=type=cache,target=/root/.cache/ms-playwright-dl,sharing=locked \
    set -eu; \
    export PLAYWRIGHT_BROWSERS_PATH=/root/.cache/ms-playwright-dl; \
    n=1; max=5; delay=10; \
    until PLAYWRIGHT_DOWNLOAD_CONNECTION_TIMEOUT=60000 npx playwright install chromium; do \
      if [ "$n" -ge "$max" ]; then \
        echo "[FATAL] playwright install chromium failed after ${max} attempts" >&2; \
        exit 1; \
      fi; \
      echo "[WARN] playwright install chromium failed (attempt ${n}/${max}), retrying in $((delay * n))s..." >&2; \
      sleep "$((delay * n))"; \
      n=$((n + 1)); \
    done; \
    mkdir -p /root/.cache/ms-playwright; \
    cp -a /root/.cache/ms-playwright-dl/. /root/.cache/ms-playwright/

# ------------------------------------------------------------
# Mobile Offsec tooling — Android + iOS(static)
# Native binaries baked into the toolbox so the batitong MCP
# mobile_* tools (adb / frida / jadx / apktool / objection /
# mitmproxy) run via docker exec with NO external MCP server.
# ------------------------------------------------------------
# 1) adb / fastboot + aapt + iOS static helpers (binutils=strings/otool-ish)
RUN apt-get update -o Acquire::Retries=3 \
 && apt-get install -y --no-install-recommends \
      adb aapt fastboot android-sdk-libsparse-utils \
      binutils scrcpy \
 && rm -rf /var/lib/apt/lists/* \
 || echo "[mobile] some apt packages unavailable (non-fatal)"

# 2) jadx (Dex-to-Java decompiler) — pinned release
RUN set -eux; \
    JADX_VER=1.5.0; \
    curl -fsSL "https://github.com/skylot/jadx/releases/download/v${JADX_VER}/jadx-${JADX_VER}.zip" \
      -o /tmp/jadx.zip; \
    mkdir -p /opt/jadx; \
    (command -v unzip >/dev/null || (apt-get update && apt-get install -y --no-install-recommends unzip && rm -rf /var/lib/apt/lists/*)); \
    unzip -q /tmp/jadx.zip -d /opt/jadx; \
    ln -sf /opt/jadx/bin/jadx /usr/local/bin/jadx; \
    ln -sf /opt/jadx/bin/jadx-gui /usr/local/bin/jadx-gui; \
    rm -f /tmp/jadx.zip; \
    jadx --version || true

# 3) apktool (APK unpack / rebuild) — wrapper + jar
RUN set -eux; \
    curl -fsSL "https://raw.githubusercontent.com/iBotPeaches/Apktool/master/scripts/linux/apktool" \
      -o /usr/local/bin/apktool; \
    APKTOOL_VER=2.9.3; \
    curl -fsSL "https://github.com/iBotPeaches/Apktool/releases/download/v${APKTOOL_VER}/apktool_${APKTOOL_VER}.jar" \
      -o /usr/local/bin/apktool.jar; \
    chmod +x /usr/local/bin/apktool /usr/local/bin/apktool.jar; \
    apktool --version || true

# ------------------------------------------------------------
# Core artefacts copiés depuis builder
# ------------------------------------------------------------
COPY --from=builder /out /out
COPY --from=builder /opt/batitong /opt/batitong

# ------------------------------------------------------------
# Environment runtime
# ------------------------------------------------------------
ENV PATH="/opt/batitong/curl/bin:/opt/batitong/python/bin:/opt/batitong/ruby/bin:${PATH}" \
    LD_LIBRARY_PATH="/usr/lib/x86_64-linux-gnu:/opt/batitong/curl/lib:/opt/batitong/python/lib:/opt/batitong/ruby/lib"

RUN ln -s /opt/batitong/python/bin/python3 /usr/local/bin/python \
 && ln -s /opt/batitong/python/bin/pip3 /usr/local/bin/pip

# ------------------------------------------------------------
# Mobile Offsec — Python instrumentation tooling
# frida-tools (frida/frida-ps/frida-trace), objection (runtime
# explore + SSL unpin), mitmproxy (traffic intercept), apkleaks
# (secret/endpoint scanner). Installed into the baked venv so
# the mobile_* MCP tools have them on PATH.
# ------------------------------------------------------------
RUN /opt/batitong/python/bin/pip3 install --no-cache-dir \
      frida-tools objection mitmproxy apkleaks \
 || echo "[mobile] pip mobile tooling install had issues (non-fatal)"

# ------------------------------------------------------------
# Offensive-security toolchain — binary exploitation, reverse
# engineering, password cracking, firmware/IoT, container escape,
# and network analysis. Baked in so the batitong MCP + the new
# offsec skills run via docker exec. Preflight availability with
# the `offsec_toolcheck` MCP tool. (Wireless/RF needs a monitor-
# mode adapter and phishing infra runs OUTSIDE the toolbox.)
# ------------------------------------------------------------
# 1) apt: RE / debug / crack / firmware / network CLIs.
#    IMPORTANT: this block now FAILS LOUDLY. The previous version ended with
#    `|| echo "non-fatal"`, so when a SINGLE package was unavailable the whole
#    atomic `apt-get install` aborted and the guard swallowed the error —
#    producing a silently TOOL-LESS image (nmap/gdb/file/john/... all absent)
#    that survived every rebuild via the Docker layer cache. Root cause was
#    `radare2`, which Ubuntu 22.04 dropped from its archive ("no installation
#    candidate"); it is now installed from the upstream .deb below. Do NOT add
#    radare2 back to this apt list.
ARG RADARE2_VERSION=6.1.8
RUN set -eux; \
    apt-get update -o Acquire::Retries=3; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      file gdb gdb-multiarch ltrace strace nasm patchelf upx-ucl yara \
      binwalk foremost john nmap masscan hcxtools flashrom openocd \
      qemu-user-static p7zip-full libcap2-bin; \
    curl -fsSL "https://github.com/radareorg/radare2/releases/download/${RADARE2_VERSION}/radare2_${RADARE2_VERSION}_amd64.deb" \
      -o /tmp/radare2.deb; \
    (dpkg -i /tmp/radare2.deb || apt-get install -f -y); \
    rm -f /tmp/radare2.deb; \
    rm -rf /var/lib/apt/lists/*; \
    # Verify the core CLIs actually landed — a missing tool now FAILS the build
    # instead of shipping a broken image.
    for t in file gdb nmap masscan radare2 rabin2 binwalk foremost john yara upx nasm patchelf; do \
      command -v "$t" >/dev/null 2>&1 || { echo "FATAL: offsec tool '$t' missing after install"; exit 1; }; \
    done

# 2) pip: pwn + RE + crack + firmware Python tooling (baked venv → on PATH)
RUN /opt/batitong/python/bin/pip3 install --no-cache-dir \
      pwntools ROPgadget ropper hashid name-that-hash capa jefferson ubi_reader \
 || echo "[offsec] pip offsec tooling had issues (non-fatal)"

# 3) gem: one_gadget (single-call execve gadget finder; baked ruby on PATH)
RUN gem install --no-document one_gadget \
 || echo "[offsec] one_gadget gem unavailable (non-fatal)"

# 4) standalone container-escape enumerators (best-effort)
RUN set -eux; \
    curl -fsSL "https://github.com/genuinetools/amicontained/releases/download/v0.4.9/amicontained-linux-amd64" \
      -o /usr/local/bin/amicontained && chmod +x /usr/local/bin/amicontained || echo "[offsec] amicontained skip"; \
    curl -fsSL "https://raw.githubusercontent.com/stealthcopter/deepce/main/deepce.sh" \
      -o /usr/local/bin/deepce && chmod +x /usr/local/bin/deepce || echo "[offsec] deepce skip"; \
    curl -fsSL "https://github.com/cdk-team/CDK/releases/download/v1.5.2/cdk_linux_amd64" \
      -o /usr/local/bin/cdk && chmod +x /usr/local/bin/cdk || echo "[offsec] cdk skip"

# ------------------------------------------------------------
# Wordlists & data
# ------------------------------------------------------------
RUN mkdir -p /usr/share/wordlists /usr/share/dirb \
 && ln -sfn /out/seclists /usr/share/seclists \
 && ln -sfn /usr/share/seclists /usr/share/wordlists/seclists \
 && ln -sfn /out/wordlists/dirb /usr/share/dirb/wordlists \
 && ln -sfn /usr/share/seclists ${DM_HOME}/seclists

# ------------------------------------------------------------
# Full rockyou.txt (134 MB) — required for hash cracking
# SecLists only ships fragments; download the real one from
# the canonical GitHub release mirror and place it where
# tools (hashcat, john, hydra) expect it.
# ------------------------------------------------------------
RUN curl -fsSL --max-redirs 5 \
      "https://github.com/brannondorsey/naive-hashcat/releases/download/data/rockyou.txt" \
      -o /usr/share/wordlists/rockyou.txt \
 && ln -sf /usr/share/wordlists/rockyou.txt \
          /usr/share/seclists/Passwords/rockyou.txt \
 && echo "[OK] rockyou.txt $(wc -l < /usr/share/wordlists/rockyou.txt) lines"

ENV SECLISTS=/usr/share/seclists \
    NUCLEI_TEMPLATES=${DM_HOME}/nuclei-templates

# ------------------------------------------------------------
# Binary and wrapper installations
# ------------------------------------------------------------
RUN test -d /out/bin || { echo "ERROR: /out/bin directory not found"; exit 1; } \
 && test "$(ls -A /out/bin 2>/dev/null)" || { echo "ERROR: /out/bin is empty"; exit 1; }

RUN for bin in /out/bin/*; do \
      install -m 755 "$bin" "/usr/local/bin/$(basename "$bin")"; \
    done

# ------------------------------------------------------------
# Post-install validation minimale
# ------------------------------------------------------------
RUN command -v nuclei >/dev/null \
 && command -v finalrecon >/dev/null \
 && command -v node >/dev/null \
 && node -e "require('playwright')"

# ------------------------------------------------------------
# Nuclei bootstrap
# ------------------------------------------------------------
RUN mkdir -p /root/nuclei-templates \
 && cp -a ${NUCLEI_TEMPLATES}/. /root/nuclei-templates/ || true \
 && nuclei -tl >/dev/null 2>&1 || true

# ------------------------------------------------------------
# Assessment client dependencies (not database servers or a Docker daemon).
# Keep before apt hardening; fail rather than silently shipping absent clients.
# Platform-specific/proprietary tools in reference Markdown are NOT auto-installed.
# ------------------------------------------------------------
COPY --from=docker:27.3.1-cli /usr/local/bin/docker /usr/local/bin/docker
RUN apt-get update -o Acquire::Retries=3 \
 && apt-get install -y --no-install-recommends \
   postgresql-client default-mysql-client iputils-ping tcpdump zip xxd \
 && rm -rf /var/lib/apt/lists/* \
 && for tool in docker psql mysql ping tcpdump zip xxd; do \
   command -v "$tool" >/dev/null 2>&1 || exit 1; \
    done \
 && docker --version

# ------------------------------------------------------------
# Hardening
# ------------------------------------------------------------
RUN apt-get purge -y login passwd libpam* gnupg* apt || true \
 && rm -rf /etc/apt /var/lib/apt /var/cache/apt

RUN mkdir -p /var/lib/dpkg \
 && : > /var/lib/dpkg/status \
 && rm -rf /var/lib/dpkg/info /var/lib/dpkg/updates


COPY conf/entrypoint-batitong.sh /entrypoint-batitong.sh
RUN sed -i 's/\r$//' /entrypoint-batitong.sh \
 && chmod +x /entrypoint-batitong.sh

ENTRYPOINT ["/entrypoint-batitong.sh"]
CMD ["bash","-lc", "sleep infinity"]