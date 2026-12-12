.PHONY: build deb

VERSION ?= 0.0.0

build:
	@mkdir -p build
	go build -o build/kssh .

# go-bin-deb keeps the files in --wd, so each package needs its own.
deb: build
	@rm -rf pkg-build
	go-bin-deb generate --file deb.json --version $(VERSION) --arch $(shell go env GOARCH) --wd pkg-build/kssh --output .
	go-bin-deb generate --file service/deb.json --version $(VERSION) --arch all --wd pkg-build/kssh-agent --output .
