FROM golang:1.27.2-alpine AS builder

WORKDIR /src

COPY go.mod ./
COPY main.go ./

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -o /credential-test-backend .

FROM scratch

COPY --from=builder /credential-test-backend /credential-test-backend

USER 65532:65532

EXPOSE 8080

ENTRYPOINT ["/credential-test-backend"]