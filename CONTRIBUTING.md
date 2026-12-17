# Contributing

Keep each change small and explain the behavior it affects. Add a focused
regression test using loopback addresses, reserved test names and
disposable credentials. Run `sh check.sh` on Linux.

The default checks skip two optional test groups. Run these separately
when changing backend recovery or maintenance timing.

```sh
GOTOOLCHAIN=local GOPROXY=off go test -count=1 -timeout=4m -tags=extended -run '^(TestMinuteOfRefusedConnections|TestHealthFailureStopsRetryClock|TestColdRefusalStaysOnSweep)$' .
GOTOOLCHAIN=local GOPROXY=off go test -count=1 -timeout=2m -tags=labtiming -run '^TestSlowRecoveryObservation$' .
```

Preserve certificate checks, bounded queues and the rule against replay.
Document any change to the protocol, limits or shutdown behavior. Use
aggregate results and state what the test did and did not cover.

Only explicitly listed files are visible to Git by default. Review new
files before listing them in `.gitignore`. Check the staged diff and
commit identity before sharing. Keep generated artifacts and local paths
out of patches. See [SECURITY.md](SECURITY.md) for private reporting.
