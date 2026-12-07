# Builds the vendoring service into a distroless image that runs as a non-root user; migrations are embedded in the binary.
# go.mod replaces ultrafinance-kit with ../ultrafinance-kit, so build from the folder holding both repos:
#   docker build -f ultrafinance-vendoring-service/Dockerfile -t ultrafinance-vendoring-service .
# Run migrations with the same image: docker run ... ultrafinance-vendoring-service migrate
# GO_VERSION follows go.mod; GOTOOLCHAIN and RUNTIME_IMAGE exist only to test builds against other local images.

ARG GO_VERSION=1.27.4
ARG RUNTIME_IMAGE=gcr.io/distroless/static-debian12:nonroot

FROM golang:${GO_VERSION}-alpine AS build
ARG GOTOOLCHAIN=local
ENV GOTOOLCHAIN=${GOTOOLCHAIN} CGO_ENABLED=0 GOOS=linux
WORKDIR /src
COPY ultrafinance-kit/go.mod ultrafinance-kit/go.sum ./ultrafinance-kit/
COPY ultrafinance-vendoring-service/go.mod ultrafinance-vendoring-service/go.sum ./ultrafinance-vendoring-service/
WORKDIR /src/ultrafinance-vendoring-service
RUN go mod download
COPY ultrafinance-kit /src/ultrafinance-kit
COPY ultrafinance-vendoring-service /src/ultrafinance-vendoring-service
RUN --mount=type=cache,target=/root/.cache/go-build go build -trimpath -ldflags="-s -w" -o /out/vendoring ./cmd/vendoring

FROM ${RUNTIME_IMAGE}
COPY --from=build /out/vendoring /vendoring
USER 65532:65532
EXPOSE 8081
ENTRYPOINT ["/vendoring"]
