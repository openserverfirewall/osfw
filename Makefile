.PHONY: test build-linux-amd64 build-linux-arm64 build-windows-amd64 build-all

test:
	go test -race ./...

build-linux-amd64:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o dist/nlkfw-linux-amd64 ./cmd/nlkfw
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o dist/nlkfw-swap-linux-amd64 ./cmd/nlkfw-swap
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o dist/nlkfw-sign-linux-amd64 ./cmd/nlkfw-sign

build-linux-arm64:
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o dist/nlkfw-linux-arm64 ./cmd/nlkfw
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o dist/nlkfw-swap-linux-arm64 ./cmd/nlkfw-swap
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o dist/nlkfw-sign-linux-arm64 ./cmd/nlkfw-sign

build-windows-amd64:
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -o dist/nlkfw-windows-amd64.exe ./cmd/nlkfw
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -o dist/nlkfw-swap.exe ./cmd/nlkfw-swap
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -o dist/nlkfw-sign.exe ./cmd/nlkfw-sign

build-all: build-linux-amd64 build-linux-arm64 build-windows-amd64
