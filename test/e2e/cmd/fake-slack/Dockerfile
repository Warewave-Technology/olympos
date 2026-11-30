# fake-slack: the lab's stand-in for the Slack Web API (test/e2e/cmd/fake-slack).
# Built from the repository root: docker build -f test/e2e/cmd/fake-slack/Dockerfile .
FROM --platform=$BUILDPLATFORM golang:1.27 AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod ./
COPY test/e2e/cmd/fake-slack ./test/e2e/cmd/fake-slack
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w" -o /out/fake-slack ./test/e2e/cmd/fake-slack

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/fake-slack /fake-slack
USER 65532:65532
ENTRYPOINT ["/fake-slack"]
