#!/usr/bin/env bash
# Builds the receiver for macOS and Windows into dist/.
set -euo pipefail
cd "$(dirname "$0")"
rm -rf dist && mkdir -p dist
flags=(-trimpath -ldflags "-s -w")

GOOS=darwin  GOARCH=arm64 CGO_ENABLED=0 go build "${flags[@]}" -o dist/mac-arm64 .
GOOS=darwin  GOARCH=amd64 CGO_ENABLED=0 go build "${flags[@]}" -o dist/mac-amd64 .
lipo -create -output dist/live2motion-receiver-mac dist/mac-arm64 dist/mac-amd64
rm dist/mac-arm64 dist/mac-amd64

GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build "${flags[@]}" -o dist/live2motion-receiver-windows-x64.exe .
GOOS=windows GOARCH=arm64 CGO_ENABLED=0 go build "${flags[@]}" -o dist/live2motion-receiver-windows-arm64.exe .

(cd dist && zip -q live2motion-receiver-mac.zip live2motion-receiver-mac \
  && shasum -a 256 live2motion-receiver-mac.zip live2motion-receiver-windows-*.exe > SHA256SUMS.txt)

ls -lh dist
