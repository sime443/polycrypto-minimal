# Polycrypto Minimal

**v0.1.0-alpha.1 / Experimental / Linux**

A small HTTPS reverse proxy for testing hybrid TLS with two private origins.
It uses the Go standard library. Run it on an isolated network with disposable
credentials and test traffic.

```text
                  HTTP/2 or HTTP/1.1                     HTTP/1.1
Client  ------------------------------>  Gateway  ------+------>  Origin A
                                                        +------>  Origin B
```

Both hops require TLS 1.3 and X25519MLKEM768. Connections use fresh
handshakes and conventional ECDSA certificates. The gateway terminates TLS
and can read application data.

## Try it locally

Use Linux with Go 1.26.11, a POSIX shell and `sha256sum`. The tests create
temporary certificates and loopback servers. No external service or key is
required.

```sh
sh check.sh
```

The check runs formatting, vet, tests and a build. It ends with
`REJECTED-EMPTY-CREDENTIALS` when the example correctly fails without
certificates. To run just the handshake and request test, use

```sh
GOTOOLCHAIN=local GOPROXY=off go test -count=1 -v -run '^TestIngressPreference$' .
```

## How requests move

- Admission selects the oldest eligible request. With the example limits,
  four newcomer places are reserved for later arrivals. Existing waiters
  keep their places until grant, cancellation or expiry.
- Each origin can hold up to ten verified HTTP/1.1 connections. Each
  forwarded request holds its connection through response delivery.
  The gateway does not replay interrupted requests.
- During shutdown, Linux can retire continuously idle HTTP/2 sockets early
  when their TCP send queues are empty. A backlog at 55 ms gets one more
  inspection at 250 ms from the same shutdown callback. Uncertain or still
  pending output stays on the ordinary shutdown path.

**Limits.** A single-process restart can interrupt requests. Overload can
produce refusals. Uploads are buffered and time-limited. Protocol upgrades,
tunnels and HTTP/3 are outside this version's scope. Use application-level
authorization for all sensitive operations.

[Run a private test](OPERATIONS.md) | [Security](SECURITY.md) |
[Contribute](CONTRIBUTING.md) | [Apache-2.0](LICENSE)

Maintained by `sime443`.
