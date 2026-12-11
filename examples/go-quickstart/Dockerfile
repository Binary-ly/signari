# The quickstart as the demo application of deploy/docker-compose.yml's `demo` profile.
# Standard library only, so a build fetches nothing but the two images, which are
# the engine's and pinned by digest as its are (TestEveryBaseImageIsPinnedByDigest).
FROM golang:1.27.4@sha256:6c84d962396dfb090cedb41e7ec9e9f979888641bb159a317a2bcb11c4f99bd5 AS build
WORKDIR /src
COPY go.mod main.go ./
RUN CGO_ENABLED=0 go build -trimpath -o /out/quickstart .

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/quickstart /quickstart
# By number, as the engine's image is, so runAsNonRoot can check it.
USER 65532:65532
ENTRYPOINT ["/quickstart"]
