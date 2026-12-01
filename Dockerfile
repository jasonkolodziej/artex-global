# syntax=docker/dockerfile:1
#
# 실행 전용 이미지(이미지 안에서 컴파일하지 않음): 상용 도구만 설치하고, **미리 컴파일한 Linux 단일 바이너리**를 넣는다.
# 바이너리는 CI 의 binaries job 이 크로스 컴파일하며(순수 Go, QEMU 없음), 목표 아키텍처별로
# 빌드 컨텍스트의 dist/<TARGETARCH>/artex 에 둔다. 이렇게 하면 다중 아키텍처 빌드에서 arm64 는 apt 계층만
# 에뮬레이션하면 되고, Next/Go 컴파일은 더 이상 에뮬레이션하지 않아 훨씬 빠르다.
#
# 로컬에서 이미지를 수동으로 빌드할 때는 먼저 바이너리를 직접 준비한다:
#   cd web && npm run build:static && cd ..
#   mkdir -p server/webui && cp -r web/out server/webui/dist
#   CGO_ENABLED=0 GOARCH=amd64 go build -tags embedui -o dist/amd64/artex ./cmd/artex
#   docker build -t artex:local .
FROM python:3.12-slim-bookworm
ARG TARGETARCH
# 컨테이너는 root 가 아닌 전용 계정(artex, 기본 UID/GID 10001)으로 실행한다.
# 바인드 마운트한 data/ · skills/ 는 이 UID 가 쓸 수 있어야 한다(README 의 업그레이드 안내 참조).
ARG ARTEX_UID=10001
ARG ARTEX_GID=10001
# Playwright 브라우저를 root 홈(~/.cache)이 아닌 공용 경로에 설치해 비 root 계정도 쓸 수 있게 한다.
ENV PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright
# 상용 도구: ripgrep / curl / vim 에 더해 recon 에 자주 쓰는 도구 묶음(필요에 따라 추가·삭제).
# Node 는 NodeSource 에서 22.x 를 설치한다: bookworm 기본 apt nodejs 는 18 이고, api-recon 의 puppeteer-core 는 >=22.12 를 요구한다.
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates ripgrep curl wget vim git jq unzip \
      dnsutils iputils-ping netcat-openbsd inetutils-telnet whois nmap libcap2-bin \
    && curl -fsSL https://deb.nodesource.com/setup_22.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*
# Playwright MCP 와 CLI 를 전역으로 미리 설치한다(런타임에 npx 로 네트워크 다운로드하지 않도록).
# @playwright/mcp: browser MCP 는 `npx @playwright/mcp` 로 바로 실행한다(전역 설치 완료, -y/@latest 불필요).
# @playwright/cli: playwright-cli 를 제공하며, 설치 후 --help 로 실행 가능 여부를 확인한다.
# 다음으로 playwright(브라우저 관리 제공)를 설치하고, --with-deps 로 chromium 과 그 시스템 의존성을 미리 깔아 둔다.
# 이렇게 하면 컨테이너 안의 MCP/CLI 가 최초 기동 시 바로 쓸 수 있고, 브라우저를 네트워크로 내려받지 않는다.
RUN npm install -g @playwright/mcp@latest @playwright/cli@latest playwright@latest \
    && playwright-cli --help \
    && playwright install --with-deps chromium \
    && rm -rf /var/lib/apt/lists/*
# 비 root 로도 nmap SYN 스캔·OS 탐지가 되도록 raw 소켓 권한(NET_RAW, Docker 기본 허용 capability)만
# 파일 capability 로 부여한다. NMAP_PRIVILEGED=1 은 nmap 이 그 권한을 쓰도록 알려 준다.
RUN setcap cap_net_raw+eip "$(readlink -f /usr/bin/nmap)" \
    && groupadd --system --gid "${ARTEX_GID}" artex \
    && useradd --system --uid "${ARTEX_UID}" --gid artex --home-dir /home/artex --create-home \
         --shell /usr/sbin/nologin artex
ENV NMAP_PRIVILEGED=1
WORKDIR /app
# 미리 컴파일한 해당 아키텍처 바이너리(dist/amd64/artex 또는 dist/arm64/artex)
COPY dist/${TARGETARCH}/artex /app/artex
# 감시 기동 스크립트: 프로세스 종료 후 종료 코드에 따라 다시 띄울지 결정하며, 화면의 원클릭 업데이트가 이 스크립트로 교체를 완료한다.
# 이 스크립트는 동시에 SIGTERM 을 artex 로 전달하는 일도 맡는다: docker stop 은 신호를 PID 1 에만 보내므로,
# 전달하지 않으면 artex 가 신호를 받지 못해 우아한 종료를 못 하고 10 초 뒤 SIGKILL 로 강제 종료된다.
COPY start.sh /app/start.sh
RUN chmod +x /app/artex /app/start.sh
COPY skills/ /app/skills/
# data/(SQLite + jwt.key) 영속화 지점. /app 전체를 artex 소유로 두는 이유: 원클릭 업데이트가
# /app/artex 바이너리를 교체하고, 스킬 설치가 /app/skills 에 쓴다.
RUN mkdir -p /app/data && chown -R artex:artex /app
VOLUME ["/app/data"]
EXPOSE 8787 8788
USER artex
# /api/health 는 인증 없이 응답하는 경량 엔드포인트다. 첫 기동(DB 연결·마이그레이션)을 위해 start-period 를 둔다.
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8787/api/health >/dev/null || exit 1
ENTRYPOINT ["/app/start.sh"]
CMD ["-addr", ":8787", "-proxy", ":8788"]
