FROM golang:1.27.5-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY sdk/ ./sdk/
COPY main.go main_test.go flags*.go dashboard.html ./
COPY assets ./assets
RUN go test ./... && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /rastro .
FROM scratch
COPY --from=build /rastro /rastro
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/rastro"]
