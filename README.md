# keychain

[![CI](https://github.com/go-macos/keychain/actions/workflows/ci.yml/badge.svg)](https://github.com/go-macos/keychain/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/go-macos/keychain.svg)](https://pkg.go.dev/github.com/go-macos/keychain)
[![License: BSD-3-Clause](https://img.shields.io/badge/License-BSD--3--Clause-blue.svg)](LICENSE)

Pure-Go (`CGO_ENABLED=0`) store for macOS Keychain **generic-password** items.
It reaches the OS through [`ebitengine/purego`](https://github.com/ebitengine/purego)
— `dlsym`'d CoreFoundation and Security C functions — so it links with **no cgo**
and **never shells out to `/usr/bin/security`** (the secret never appears in any
process's argv). It is a sibling of `go-macos/notify` and reuses
[`go-macos/objc`](https://github.com/go-macos/objc) for the canonical framework
paths.

## API

Three byte-oriented calls over a `(service, account)` pair, each backed by one
`kSecClassGenericPassword` item:

```go
import "github.com/go-macos/keychain"

// Store (adds on first write, overwrites in place afterwards).
err := keychain.Set("my-app", "alice@example.com", []byte(secretJSON))

// Read (keychain.ErrNotFound when absent).
secret, err := keychain.Get("my-app", "alice@example.com")

// Remove (deleting an absent item is not an error).
err = keychain.Delete("my-app", "alice@example.com")
```

Errors are typed and comparable with `errors.Is` / `errors.As`:

| Error | Meaning |
| --- | --- |
| `ErrNotFound` | `Get` found no item for the pair |
| `ErrEmptySecret` | `Set` was given an empty secret (the Keychain cannot hold one) |
| `ErrUnsupported` | called on a non-darwin platform |
| `*Error` | any other Security-framework failure; carries `Op` and the raw `Status` (OSStatus) |

### Access control

By default an item is a plain generic password. To protect it with a
`SecAccessControl`, pass `WithAccessControl`:

```go
// Gate every read behind Touch ID or the device passcode.
err := keychain.Set("my-app", "alice", secret, keychain.WithAccessControl(keychain.UserPresence))

// At-rest protection (WhenUnlockedThisDeviceOnly) with no interactive prompt.
err := keychain.Set("my-app", "alice", secret, keychain.WithAccessControl(0))
```

Access-controlled items are pinned to
`kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (never synced to iCloud) and are
replaced atomically (delete-then-add) on each write. Reading a `UserPresence`
item triggers the system biometric prompt.

### Secure Enclave signing keys

`NewSecureEnclaveKey` creates a non-exportable ECDSA P-256 key inside the
Secure Enclave; `Sign` signs with it (ASN.1 DER over the SHA-256 of the
message); `PublicKey` is the 65-byte X9.63 point.

```go
k, err := keychain.NewSecureEnclaveKey()
os.WriteFile("/var/db/app/machine.key", k.Blob(), 0o600) // opaque handle, not the key
...
k, err = keychain.LoadSecureEnclaveKey(blob)             // same key, same public key
der, err := k.Sign(message)
```

The key is **not** stored in a keychain: a permanent Secure Enclave key needs
a `keychain-access-groups` entitlement, and an unsigned binary gets
`-34018`. The caller persists `Blob()` (the key's `kSecAttrTokenOID`, a wrapped
handle that only this machine's Secure Enclave can use) and reloads it with
`LoadSecureEnclaveKey`. Needs no code signing and no entitlement (measured
with an unsigned binary on Apple silicon). On a Mac without a Secure Enclave,
creation fails with `*Error`; the tests skip there.

Errors of `LoadSecureEnclaveKey`:

- `ErrSecureEnclaveBlob`: the blob is not a representation this Secure Enclave
  accepts. It is **not** licence to make a new key (the same code can come from
  a Secure Enclave that is briefly unreachable): stop and tell an operator.
- `*Error` with `Op` `secureenclave-load-timeout`: a call into Security.framework
  blocked (30 s deadline over the whole load: key creation from the blob, the
  public-key copies and the probe signature; which of them blocks was not
  instrumented). Measured on a real Secure Enclave over a 324-byte blob
  with one bit flipped (bit 0 of each byte, 324 cases; not all 2592 flips):
  256 refused, 62 blocked (the last 62 bytes, every time), 6
  still loaded and signed with the original key. A damaged blob can therefore
  time out instead of being refused. Do not retry in a loop and do not replace
  the key: a timed-out call keeps an OS thread until Security.framework
  returns, so while one is stuck every further load or creation returns the
  timeout at once.
- `NewSecureEnclaveKey` has the same deadline (`secureenclave-create-timeout`):
  after a hang the Secure Enclave can refuse to create keys for a long time
  (measured: at least 30 minutes).
- `*Error` with `Op` `secureenclave-busy`: another load or creation is in
  flight; only one runs at a time, so concurrent callers cannot each pin an OS
  thread. Not a hardware verdict and not a timeout: do not make a new key,
  retry later.
- `SecureEnclaveKey.Sign` has the same deadline (`secureenclave-sign-timeout`);
  once one has timed out, further Sign calls on that key fail at once. `Close` never
  blocks: the reference is released when the Sign calls in flight return.

## Why not `zalando/go-keyring` or `os/exec`?

`go-keyring` shells out to the `security` CLI on macOS, which puts the secret on
a command line and adds a runtime dependency on an external binary. This package
binds the Security framework in-process instead — nothing to install, nothing in
argv, and it builds `CGO_ENABLED=0`.

## Platforms

Darwin only. Every exported symbol is defined on all platforms so consumers
cross-compile; on non-darwin `GOOS` the functions return `ErrUnsupported`.

## Testing

The darwin lane runs a real, on-device `store → get → update → delete` round
trip against the login Keychain (plain and access-controlled, no biometric
prompt), plus an FFI-plumbing check that every symbol resolved. The
OS-independent logic (empty-secret guard, not-found mapping, error wrapping,
load-error propagation) is covered to 100% on every lane through injected
backend seams. `CGO_ENABLED=0` throughout.

```
CGO_ENABLED=0 go test ./...
```

## License

BSD-3-Clause. See [LICENSE](LICENSE).
