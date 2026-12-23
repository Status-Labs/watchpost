# Generated code and app.css are committed, so this only needs Go.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd cmd
COPY internal internal
ARG TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /watchpost ./cmd/watchpost

# No shell or package manager. Includes CA certificates and runs as a non-root user.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /watchpost /watchpost
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=6s --start-period=10s --start-interval=1s CMD ["/watchpost", "healthcheck"]
ENTRYPOINT ["/watchpost"]
CMD ["serve"]
