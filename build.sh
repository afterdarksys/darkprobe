#!/bin/sh
set -eu
cd "$(dirname "$0")"

build() {
    mkdir -p bin
    go build -o bin/darkprobe .
    go build -o bin/darkprobed ./cmd/darkprobed
    echo "Built bin/darkprobe and bin/darkprobed"
}

install_binaries() {
    prefix="${PREFIX:-/usr/local}"
    for name in darkprobe darkprobed; do
        if [ ! -f "bin/$name" ]; then
            echo "Run ./build.sh build first" >&2
            exit 1
        fi
    done
    mkdir -p "$prefix/bin"
    install -m 755 bin/darkprobe bin/darkprobed "$prefix/bin/"
}

case "${1:-build}" in
    build) build ;;
    test) go test -race ./...; go vet ./... ;;
    clean) rm -f bin/darkprobe bin/darkprobed ;;
    install) install_binaries ;;
    all) build; install_binaries ;;
    *) echo "Usage: $0 [build|test|clean|install|all] (PREFIX controls install location)" >&2; exit 1 ;;
esac
