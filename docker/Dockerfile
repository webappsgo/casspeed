FROM casjaysdev/go:latest AS builder

ARG TARGETARCH
ARG VERSION=devel
ARG BUILD_DATE
ARG BUILD_EPOCH=0
ARG COMMIT_ID=unknown
ARG OFFICIAL_SITE

WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN set -eu; \
	PROJECT_ORG="$(sed -n 's/^project_org:[[:space:]]*//p' IDEA.md | head -n1 | tr -d '[:space:]')"; \
	INTERNAL_NAME="$(sed -n 's/^internal_name:[[:space:]]*//p' IDEA.md | head -n1 | tr -d '[:space:]')"; \
	if [ -z "$PROJECT_ORG" ] || [ -z "$INTERNAL_NAME" ]; then echo 'ERROR: IDEA.md must define project_org and internal_name' >&2; exit 1; fi; \
	PROJECT_TMP_DIR="${TMPDIR:-$HOME/.local/tmp}/$PROJECT_ORG/$INTERNAL_NAME"; \
	mkdir -p "$PROJECT_TMP_DIR/runs"; \
	PROJECT_TMP_DIR="$PROJECT_TMP_DIR" go run ./src/apigen -check
RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} go build -buildvcs=false -trimpath \
    -ldflags "-s -w -X 'main.Version=${VERSION}' -X 'main.CommitID=${COMMIT_ID}' -X 'main.BuildEpoch=${BUILD_EPOCH}' -X 'main.OfficialSite=${OFFICIAL_SITE}'" \
    -o /app/binary/casspeed ./src

FROM alpine:latest

RUN apk upgrade --no-cache && apk add --no-cache git curl bash tini tor i2pd tzdata ca-certificates
COPY --from=builder /app/binary/casspeed /usr/local/bin/casspeed
COPY docker/rootfs/ /
COPY docker/Dockerfile /root/Dockerfile

ENV TZ=America/New_York \
    DATABASE_DIR=/data/db/sqlite

EXPOSE 80
STOPSIGNAL SIGRTMIN+3
HEALTHCHECK --start-period=10m --interval=5m --timeout=15s --retries=3 CMD /usr/local/bin/casspeed --status || exit 1
ENTRYPOINT ["tini", "-p", "SIGTERM", "--", "/usr/local/bin/entrypoint.sh"]
