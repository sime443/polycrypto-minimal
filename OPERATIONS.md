# Private test setup

Start with `sh check.sh` for the self-contained test. The steps below are
for an operator with two test origins and a private certificate authority.

## Build and configure

```sh
umask 077
CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off GOWORK=off GOENV=off \
  go build -trimpath -buildvcs=false -o polycrypto-minimal .
./polycrypto-minimal -version
cp gateway.example.json gateway.json
```

Use a fresh directory for the example. Keep the working configuration,
keys and CA material outside any source archive. Paths in the configuration
are relative to the configuration file unless absolute.

| Setting | Requirement |
| --- | --- |
| `listen`, `origins` | One listener and exactly two origins. Use three distinct private or loopback IP and port pairs in canonical form. |
| `server_name`, `origin_name` | Distinct lowercase DNS names. Both origins share the second name. Use matching certificate DNS SANs. |
| `cert_file`, `key_file` | PEM ingress leaf followed by any intermediates, and its matching private key in a separate file. |
| `ingress_ca_file`, `origin_ca_file` | PEM trust roots for their respective hops. Use separate trust domains. |
| `client_ca_file` | Optional trust for client certificates. A client can still connect without a certificate. |
| `max_connections` | 1 to 1024 front connections. |
| `max_in_flight` | 1 to 20 requests. |
| `max_body_bytes` | 1 byte to 8 MiB per body. The product with `max_in_flight` must stay at or below 64 MiB. |
| `requests_per_second`, `burst` | Positive integers up to 10000 and 1000 respectively. |

Use ECDSA P-256, P-384 or P-521 keys and ECDSA signatures with SHA-256,
SHA-384 or SHA-512 throughout the chain, including the trust roots.
Configure both origins for the same hybrid TLS group as the gateway,
HTTP/1.1 via ALPN, persistent connections, and a `GET /health` response of
HTTP 200 with exactly three bytes, `ok` followed by a newline.

## Start and observe

```sh
./polycrypto-minimal -config gateway.json -check
./polycrypto-minimal -config gateway.json
```

The first command only checks local files and settings. Once the gateway
is running, use a second terminal for the independent probes.

```sh
./polycrypto-minimal -config gateway.json -monitor -once
```

A successful cycle needs a healthy client path and both healthy origins.
The monitor requires the configuration and trust bundles. It can run
without access to the gateway private key. The local readiness route
`GET /_polycrypto/ready` can return 204 with one usable origin connection.
The request still passes through admission.

Clients must send the configured gateway name as SNI and HTTP authority.
The authority may include the listener port. Start with read-only test
requests. The gateway also accepts POST, PUT, PATCH and DELETE. Enforce
access and method restrictions at the application.

## Stop and recover

Validate a replacement before stopping the running process. Send SIGTERM
and wait for shutdown. The process uses a 30-second drain deadline.
Start the replacement and repeat the monitor check. If it fails, stop it
and restore the previous tested binary and configuration together. Expect
a gap during replacement. Check the origin for the outcome of an interrupted
write before considering any retry.
