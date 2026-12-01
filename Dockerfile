# syntax=docker/dockerfile:1.7
#
# Log Source Prioritization — container image
#   docker build --build-arg VERSION=0.1.0-beta.1 -t logsourceprioritization .
#
# Build stage runs on the build machine's architecture and cross-publishes for the target,
# so multi-arch builds need no QEMU. The final stage is Ubuntu "chiseled": no shell, no package
# manager, non-root. That is also why it has no RUN instructions and the HEALTHCHECK uses exec form.

ARG DOTNET_VERSION=10.0

FROM --platform=$BUILDPLATFORM mcr.microsoft.com/dotnet/sdk:${DOTNET_VERSION}-noble AS build
ARG TARGETARCH
ARG VERSION=0.0.0-dev
WORKDIR /src

# Restore first so the package layer is cached between source changes.
# global.json pins the SDK band, nuget.config pins nuget.org as the only package source.
COPY global.json nuget.config ./
COPY src/LogPriority.Core/LogPriority.Core.csproj src/LogPriority.Core/
COPY src/LogPriority.Cli/LogPriority.Cli.csproj  src/LogPriority.Cli/
# Same self-contained settings as the publish below, or restore skips the Linux runtime pack.
RUN dotnet restore src/LogPriority.Cli/LogPriority.Cli.csproj -a "$TARGETARCH" \
      -p:SelfContained=true -p:PublishSingleFile=true -p:UseAppHost=true

COPY src/ src/
# UseAppHost=true: the project turns the native launcher off for Windows dev machines (application
# control blocks unsigned exes there); the single-file Linux binary /app/logpriority needs it.
RUN dotnet publish src/LogPriority.Cli/LogPriority.Cli.csproj \
      -c Release -a "$TARGETARCH" --no-restore \
      --self-contained true \
      -p:UseAppHost=true \
      -p:PublishSingleFile=true \
      -p:InvariantGlobalization=true \
      -p:Version="$VERSION" \
      -p:DebugType=none \
      -o /out \
 && mkdir -p /data-skel

FROM mcr.microsoft.com/dotnet/runtime-deps:${DOTNET_VERSION}-noble-chiseled AS final
ARG VERSION=0.0.0-dev

LABEL org.opencontainers.image.title="Log Source Prioritization" \
      org.opencontainers.image.description="Local assessment of Microsoft Sentinel and Defender XDR log source coverage against the Log Baseline, with prioritised recommendations." \
      org.opencontainers.image.vendor="Cerberus Cyber Consulting BV" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.source="https://github.com/Cerberus-Cyber-Consulting/LogSourcePrioritization" \
      org.opencontainers.image.documentation="https://logsources.cerberuscyberconsulting.com/" \
      org.opencontainers.image.version="${VERSION}"

COPY --from=build /out/logpriority          /app/logpriority
COPY ui/                                   /app/ui/
COPY samples/                              /app/samples/
# The Log Baseline (CC BY 4.0, by Truls @ infernux.no), vendored unmodified with its LICENSE.md and
# SNAPSHOT.json; checked against its manifest checksums at startup. Plus LSP's own extension data.
COPY baseline/                             /app/baseline/
COPY baseline-extensions/                  /app/baseline-extensions/
COPY attack/                               /app/attack/
COPY LICENSE THIRD-PARTY-NOTICES.md        /app/
COPY licenses/                             /app/licenses/
# /data must exist and belong to the app user: a new named volume copies this ownership.
COPY --from=build --chown=1654:1654 /data-skel /data

ENV LOGPRIORITY_DATA=/data \
    LOGPRIORITY_SAMPLES=/app/samples \
    LOGPRIORITY_UI=/app/ui \
    LOGPRIORITY_BASELINE=/app/baseline/log-baseline \
    LOGPRIORITY_LISTEN=http://+:5181/ \
    LOGPRIORITY_PUBLIC_URL=http://localhost:5181 \
    LOGPRIORITY_UPDATE_CHECK=true \
    DOTNET_EnableDiagnostics=0

WORKDIR /app
VOLUME ["/data"]
EXPOSE 5181
# uid 1654 = "app", the non-root user that ships in the .NET chiseled images.
USER 1654

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/app/logpriority", "health"]

ENTRYPOINT ["/app/logpriority"]
CMD ["serve"]
