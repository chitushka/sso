FROM node:22-alpine AS ui
WORKDIR /ui
ARG VERSION=dev
ENV VITE_APP_VERSION=${VERSION}
COPY web/admin/package.json web/admin/package-lock.json ./
RUN --mount=type=cache,id=sso-npm,target=/root/.npm npm ci --no-audit --no-fund
COPY web/admin .
RUN npm run build

FROM golang:1.26.11-alpine AS build
WORKDIR /src
RUN apk add --no-cache git ca-certificates
COPY go.mod go.sum* ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY migrations ./migrations
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags "-X main.version=${VERSION}" -o /out/sso-api ./cmd/api

FROM alpine:3.24
RUN adduser -D -H -u 10001 appuser && apk add --no-cache ca-certificates
WORKDIR /app
COPY --from=build /out/sso-api /app/sso-api
COPY migrations /app/migrations
COPY --from=ui /ui/dist /app/web/admin/dist
USER appuser
EXPOSE 8080
ENTRYPOINT ["/app/sso-api"]
