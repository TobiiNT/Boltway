# The credential broker, as one image for every deployment.
#
# Build context is the repository root, as for the other two hosts; CI passes the same.
#
#   docker build -f hosts/Boltway.Broker.Host/Dockerfile -t boltway-broker .
#
# The build stage is the authorization server's, line for line, and its Dockerfile carries the
# reasons: why the SDK tag floats with `global.json` set to `latestFeature`, and why
# `.editorconfig` is copied with the manifests. A third copy of those paragraphs would be the one
# that stops being true first; a difference between the three stages is the thing worth a comment.
FROM mcr.microsoft.com/dotnet/sdk:10.0-alpine AS build

WORKDIR /src

COPY Directory.Build.props Directory.Packages.props global.json .editorconfig README.md ./
COPY src/ src/
COPY hosts/ hosts/
RUN dotnet restore hosts/Boltway.Broker.Host/Boltway.Broker.Host.csproj

RUN dotnet publish hosts/Boltway.Broker.Host/Boltway.Broker.Host.csproj \
    -c Release -o /app --no-restore

FROM mcr.microsoft.com/dotnet/aspnet:10.0-alpine

WORKDIR /app
ENV ASPNETCORE_URLS=http://+:8080 \
    DOTNET_RUNNING_IN_CONTAINER=true

COPY --from=build /app ./

RUN apk add --no-cache curl

# No Data Protection key directory, unlike the other two hosts: the broker sets no cookie and keeps
# no state between requests, so there is nothing for a key ring to protect and no volume to mount.

# The broker runs as $APP_UID, which the base image sets to 1654 (measured on aspnet:10.0-alpine,
# 2026-12-04: `id` in the container prints uid=1654(app) gid=1654(app)). A deployment needs that
# number, because the secret files are refused unless only their owner can read them (0400 or
# 0600, FileSecretSource): a key file owned by root and mounted read-only is unreadable to this
# user, and one opened to its group or to others is refused by the broker. So the deployment
# chowns each file to 1654 on the host before mounting the directory. README.md beside this file
# says the same for an operator.
USER $APP_UID
EXPOSE 8080

# Which build this is, from CI's build args, as for the other two hosts (their Dockerfiles say why
# the image and not the deployment supplies it). The broker's /health does not report either yet:
# it answers `{"status":"ok"}` and nothing else, so for now these are visible to `docker inspect`
# and the process environment, not to a probe from outside.
ARG BUILD_SHA=""
ENV BUILD_SHA=$BUILD_SHA

ARG BUILD_NUMBER=""
ENV BUILD_NUMBER=$BUILD_NUMBER

# Liveness. /health is anonymous and touches nothing outside the process; a host whose rules,
# settings or issuer keys did not load never binds the port, so it never answers this at all.
HEALTHCHECK --interval=30s --timeout=3s --start-period=15s \
  CMD curl -fsS http://127.0.0.1:8080/health || exit 1

ENTRYPOINT ["dotnet", "Boltway.Broker.Host.dll"]
