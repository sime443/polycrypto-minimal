# Security and privacy

This alpha is intended for isolated evaluation with synthetic data.
Assume that the gateway and the origins are trusted to read traffic.
Hybrid key exchange is paired with conventional certificate signatures.
Optional client certificates do not require every client to authenticate.

The gateway sets forwarding headers that can carry the client address to
an origin. Diagnostics can include addresses, service names, certificate
fingerprints, request IDs, timestamps and local paths. Restrict log access
and retention. Use synthetic values when discussing a result.

## Reporting a concern

Use a private vulnerability report if the project offers that option.
Otherwise ask the maintainer for a private channel without disclosing the
issue. Keep security details out of public issues and pull requests.

Include the version, expected and observed behavior, and a minimal test
with disposable credentials. Never send live keys, tokens, certificates,
configuration files, packet captures, raw logs or user data.
