.PHONY: build deb

build:
	@mkdir -p build
	go build -o build/kssh .

deb: build
	@rm -rf pkg-build
	go-bin-deb generate --arch $(shell go env GOARCH)
