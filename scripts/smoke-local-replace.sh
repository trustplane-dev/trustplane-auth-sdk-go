#!/bin/sh
set -eu

repo=$(pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

cd "$tmp"
go mod init example.com/trustplane-auth-sdk-go-smoke
go mod edit -require=github.com/trustplane-dev/trustplane-auth-sdk-go@v0.0.0
go mod edit -replace=github.com/trustplane-dev/trustplane-auth-sdk-go="$repo"
cat > main.go <<'GO'
package main

import trustplane "github.com/trustplane-dev/trustplane-auth-sdk-go"

func main() {
	_ = trustplane.HeaderAuthorization
	_ = trustplane.BodySHA256(nil)
}
GO
go mod tidy
go test ./...
