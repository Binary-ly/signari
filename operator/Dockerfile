# The operator: a static binary, run as nobody, nothing else in the image. The build
# image pinned to a digest as engine/Dockerfile's are, and for its reason.
FROM golang:1.26.12@sha256:5f240956f965ebed294243ca174e775f8357e25d3a7bce8923d69c0909b08f7f AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags=-s -o /signari-operator .

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /signari-operator /signari-operator
USER 65532:65532
ENTRYPOINT ["/signari-operator"]
