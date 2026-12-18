# syntax=docker/dockerfile:1
# The build stage runs natively and cross-compiles for the target platform.
FROM --platform=$BUILDPLATFORM golang:1-alpine AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod ./
COPY *.go ./
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /mailgate .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /mailgate /mailgate
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/mailgate"]
