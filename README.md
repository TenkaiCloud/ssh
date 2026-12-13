# @tenkaicloud/ssh

An SSH client for Node.js with hybrid post-quantum key exchange, built on [russh](https://github.com/Eugeny/russh) for [Tenkai](https://tenkai.cloud) and limited to what Tenkai needs (see [Scope and limitations](#scope-and-limitations)). It exposes a promise-based ESM API from `@tenkaicloud/ssh` and an [ssh2](https://github.com/mscdex/ssh2)-shaped `Client` from `@tenkaicloud/ssh/ssh2`.

## Post-quantum key exchange

The client requires a hybrid post-quantum key exchange and negotiates the one the server supports:

| Server                                            | Key exchange             |
| ------------------------------------------------- | ------------------------ |
| OpenSSH 9.9 and later (e.g. Debian 13)            | `mlkem768x25519-sha256`  |
| OpenSSH 9.0 to 9.8 (e.g. Debian 12, Ubuntu 24.04) | `sntrup761x25519-sha512` |

A server that offers neither, such as OpenSSH before 9.0 (Debian 11, Ubuntu 22.04) or one limited to `curve25519-sha256`, is refused with `WEAK_KEX` instead of falling back to a classical exchange.

Both exchanges are hybrid: X25519 remains in the handshake, so the session stays protected by classical X25519 even if the post-quantum half is ever broken.

## Prerelease status

Versions are published under the `next` dist-tag because some of russh's dependencies are still release candidates, including `sntrup-kem`, which is unaudited. Because the key exchange stays hybrid with X25519, a weakness in the post-quantum primitive does not weaken the classical exchange.

## Install

Requires Node.js 24 or later (ESM).

```sh
npm install @tenkaicloud/ssh@next
```

Prebuilt native binaries are included for:

- Linux x64 and arm64 (glibc 2.17+ and musl)
- macOS x64 and arm64

No Rust toolchain is needed to install or run the package.

## Usage

```ts
import { readFileSync } from 'node:fs';
import { connect } from '@tenkaicloud/ssh';

await using session = await connect({
	host: 'server.example.com',
	port: 22,
	username: 'deploy',
	privateKey: readFileSync('/home/deploy/.ssh/id_ed25519'),
	hostKeyFingerprint: 'SHA256:...', // as printed by `ssh-keygen -lf`
});

console.log('kex:', session.kex); // e.g. mlkem768x25519-sha256

const { stdout, stderr, exitCode, signal, truncated } = await session.exec('uptime');
console.log(stdout, exitCode);
```

### Generate an Ed25519 key pair

```ts
import { generateEd25519KeyPair, type Ed25519KeyPair } from '@tenkaicloud/ssh';

const { publicKey, privateKey }: Ed25519KeyPair = generateEd25519KeyPair();
```

`generateEd25519KeyPair()` runs synchronously in the native library. Each call returns two strings in memory, without writing files or logging the keys:

- `publicKey` is one `ssh-ed25519 <base64>` line without a comment or trailing newline. Add it to the server's `authorized_keys`.
- `privateKey` is the matching **unencrypted** OpenSSH private key. Keep it secret and pass it directly to `connect({ privateKey, ... })`.

### Sessions and commands

- `connect(options)` connects, authenticates, and resolves to a `Session`. It accepts `signal` (`AbortSignal`) and rejects with `SshError`. An unusable key rejects with `INVALID_KEY` before any connection is opened.
- `session.kex` returns the negotiated key exchange algorithm.
- `session.closed` is a `Promise<SshError | null>` that never rejects: it resolves to `null` after a local `close()` or `destroy()`, or to an `SshError` (`CONNECTION_LOST`) if the session ends unexpectedly.
- `session.exec(command, { input, maxOutputBytes, pty, signal })` runs a command to completion and resolves to `{ stdout, stderr, exitCode, signal, truncated }`. Non-zero exit codes resolve rather than reject. `input` may be a `string`, `Uint8Array`, or `Readable` (when omitted, stdin closes immediately). `maxOutputBytes` caps stdout and stderr individually and sets `truncated: true` if output was dropped. `exitCode: null` (with `signal: null`) means the outcome is unknown, such as when the session dropped.
- `session.spawn(command, { pty, signal })` starts a command and returns a `Channel`. Pass `pty: { rows, cols }` to allocate an `xterm-256color` pseudo-terminal.
- `session.openUnixSocket(path, { signal })` opens a `Channel` to a Unix socket on the server, such as `/var/run/docker.sock`.
- `session.close()` disconnects politely and cuts the connection after 2 seconds if unanswered. `session.destroy()` cuts the connection immediately. `Session` implements `Symbol.asyncDispose`, so `await using` calls `close()` when leaving the block.
- `connect({ sock, ... })` takes an unread Node.js `net.Socket` (connecting or connected) if you need custom DNS lookup or address filtering. The client duplicates the file descriptor and destroys the Node socket, also when `connect` fails. Node reads a socket as soon as it connects, so pause it (`sock.pause()`) before it connects if you wait for `'connect'` yourself.

### Channels

`Channel` is a Node.js `Duplex` stream (readable stdout, writable stdin) with:

- `stderr`: a `Readable` stream for standard error.
- `exit`: a `Promise<{ exitCode: number | null; signal: string | null }>` that resolves once the channel closes and never rejects.
- `endReason`: `'closed' | 'destroyed' | 'overflow' | 'session' | null`.
- `resize({ rows, cols })`: resizes a pseudo-terminal.
- `Symbol.asyncDispose`: destroys the channel if still open and waits for `exit`, so `await using` cleans up spawned commands and forwarded sockets automatically.

```ts
await using logs = await session.spawn('journalctl -f');
for await (const chunk of logs) {
	process.stdout.write(chunk);
}
```

### ssh2-compatible client

To swap out `ssh2` without rewriting existing callers, import `Client` from `@tenkaicloud/ssh/ssh2`:

```ts
import { readFileSync } from 'node:fs';
import { Client } from '@tenkaicloud/ssh/ssh2';

const client = new Client();
client.on('ready', () => {
	client.exec('uptime', (error, channel) => {
		if (error) throw error;
		channel.on('data', (chunk) => process.stdout.write(chunk));
		channel.stderr.on('data', (chunk) => process.stderr.write(chunk));
		channel.on('close', (code) => {
			console.log('exit:', code);
			client.end();
		});
	});
});
client.on('error', (error) => console.error(error.code, error.message));
client.connect({
	host: 'server.example.com',
	username: 'deploy',
	privateKey: readFileSync('/home/deploy/.ssh/id_ed25519'),
	hostKeyFingerprint: 'SHA256:...',
});
```

`Client` supports `exec(command, [options], callback)`, `openssh_forwardOutStreamLocal(path, callback)`, `end()`, `destroy()`, `kex`, and `channel.setWindow(rows, cols)`. Unlike `connect()`, `client.connect()` throws `INVALID_KEY` synchronously before connecting.

## Scope and limitations

This package is the SSH client of [Tenkai](https://tenkai.cloud), which uses it to run commands and reach the Docker socket on the servers it manages. Its scope is what Tenkai needs, and it stays that way: support for other keys, authentication methods, platforms or protocols is out of scope, so please do not open issues or pull requests to add them. Bug reports and fixes within this scope are welcome.

In practice:

- **Keys:** Unencrypted OpenSSH Ed25519 user keys and Ed25519 host keys only. Passing any other key format (including RSA, ECDSA, or encrypted keys) fails with `INVALID_KEY` before opening a connection.
- **Authentication:** Public-key authentication only. No password, keyboard-interactive, or SSH agent authentication.
- **Key exchange:** A hybrid post-quantum key exchange and strict key exchange (the Terrapin mitigation) are both required. Servers without them are refused with `WEAK_KEX`.
- **Omitted features:** No SFTP, no TCP port forwarding, no SSH agent, and no Windows support.

## Differences from ssh2

- **Host verification is always required.** Provide either `hostKeyFingerprint` or `hostVerifier`. `hostVerifier(key)` receives the server's Ed25519 host key as a `Buffer` in SSH wire format and trusts the server only if it returns `true` synchronously. Any other value (including a Promise) or a thrown exception refuses the server with `HOST_KEY_REJECTED` (preserving any thrown error on `error.cause`). Verification runs on the first key exchange only, matching OpenSSH and ssh2.
- **Unread channels close instead of throttling.** A channel nobody reads never blocks other channels on the same session. If unread stdout, or unread stderr, exceeds `maxUnreadBytes` (default `64 MiB`, in bytes, or in characters on a `stderr` given `setEncoding()`), the channel closes with `exitCode: null` (`close(null)`) and `channel.endReason === 'overflow'`.
- **`exitCode: null` / `close(null)` means the result is unknown.** `'close'` fires once, after `'end'`, with `(exitCode, signal)`. A `null` exit code (with a `null` signal) means the outcome is unknown: the session dropped, the channel was destroyed, or unread output exceeded `maxUnreadBytes`.
- **Resource lifetime.** `Session` and `Channel` support `await using` (`Symbol.asyncDispose`). If you do not use `await using`, call `close()` or `destroy()` explicitly: an open session holds Node's event loop until closed, and an unclosed channel stays open until its command or session ends.

## Error codes

All errors are instances of `SshError` with a `code` property:

| Code                    | Meaning                                                                                                                                                |
| ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `CONNECT_FAILED`        | TCP connection, socket handoff, or protocol handshake failed                                                                                           |
| `HANDSHAKE_TIMEOUT`     | Connection or authentication exceeded `readyTimeout` (`level: 'client-timeout'`)                                                                       |
| `HOST_KEY_REJECTED`     | Host key did not match `hostKeyFingerprint` or was rejected by `hostVerifier`                                                                          |
| `CLIENT_AUTHENTICATION` | Server rejected the user key (`level: 'client-authentication'`)                                                                                        |
| `WEAK_KEX`              | Server offers no hybrid post-quantum key exchange, or no strict key exchange                                                                           |
| `INVALID_KEY`           | Private key is missing, malformed, encrypted, or not Ed25519 (rejected by `connect()` or thrown synchronously by `Client.connect()` before connecting) |
| `KEY_GENERATION_FAILED` | `generateEd25519KeyPair()` could not generate or encode the key pair                                                                                   |
| `ABORTED`               | Operation was cancelled (`name: 'AbortError'`)                                                                                                         |
| `CHANNEL_FAILED`        | Server refused to open a channel, allocate a PTY, or start the command                                                                                 |
| `CONNECTION_LOST`       | Session ended while opening or using a channel                                                                                                         |
| `NOT_CONNECTED`         | `@tenkaicloud/ssh/ssh2` `Client` method was called before `'ready'` or without an active session                                                       |

## Development and testing

Building from source requires a Rust toolchain. Running the test suite requires Docker and `ssh-keygen`.

```sh
yarn install
yarn build
cargo test --locked           # checks the leading-zero Ed25519 case against ssh-keygen
eval "$(test/start-sshd.sh)"   # starts OpenSSH in Docker (default debian:12; BASE=debian:13 for ML-KEM)
yarn test
yarn typecheck
yarn lint
```

## License

MIT
