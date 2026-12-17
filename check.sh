#!/bin/sh
# Local, offline checks for an ordinary Linux checkout. Run from the module root.
set -eu
export CGO_ENABLED=0 GOTOOLCHAIN=local GOWORK=off GOPROXY=off GOENV=off GOTELEMETRY=off
umask 077
scratch=$(mktemp -d)
trap 'rm -f "$scratch/minimal" "$scratch/example.json" "$scratch/check.log" ; rmdir "$scratch"' EXIT
go version
format=$(gofmt -l .)
if [ -n "$format" ]; then
    printf 'Run gofmt on these files\n%s\n' "$format" >&2
    exit 1
fi
go vet ./...
echo VET-OK
go test -count=1 -timeout=90s -v ./...
echo UNIT-OK
go build -trimpath -buildvcs=false -o "$scratch/minimal" .
"$scratch/minimal" -version
(cd "$scratch" && sha256sum minimal)
# Use a clean directory even if the developer has a configured tls/ beside the example.
cp gateway.example.json "$scratch/example.json"
if "$scratch/minimal" -check -config "$scratch/example.json" > "$scratch/check.log" 2>&1; then
    echo 'The unconfigured sample unexpectedly passed' >&2
    exit 1
fi
grep -q -F 'ingress trust: open ' "$scratch/check.log"
grep -q -F 'tls/ingress-ca.pem: no such file or directory' "$scratch/check.log"
echo REJECTED-EMPTY-CREDENTIALS
