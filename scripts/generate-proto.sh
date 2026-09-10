#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
# Requires protoc and protoc-gen-go / protoc-gen-go-grpc in PATH.
# source_relative prevents a duplicate module-path directory tree.
protoc --go_out=. --go_opt=paths=source_relative \
  --go-grpc_out=. --go-grpc_opt=paths=source_relative proto/darkprobe.proto
