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

### Generate a key pair

```ts
import {
	generateEcdsaP384KeyPair,
	generateEd25519KeyPair,
	type EcdsaP384KeyPair,
	type Ed25519KeyPair,
} from '@tenkaicloud/ssh';

const ecdsa: EcdsaP384KeyPair = generateEcdsaP384KeyPair();
const ed25519: Ed25519KeyPair = generateEd25519KeyPair();
```

`generateEcdsaP384KeyPair()` and `generateEd25519KeyPair()` run synchronously in the native library. Each call returns two strings in memory, without writing files or logging the keys:

- `publicKey` is one `ecdsa-sha2-nistp384 <base64>` or `ssh-ed25519 <base64>` line without a comment or trailing newline. Add it to the server's `authorized_keys`.
- `privateKey` is the matching **unencrypted** OpenSSH private key. Keep it secret and pass it directly to `connect({ privateKey, ... })`.

### Sessions and commands

- `connect(options)` connects, authenticates, and resolves to a `Session`. It accepts `signal` (`AbortSignal`) and rejects with `SshError`. An unusable key rejects with `INVALID_KEY`, and an unsupported `hostKeyAlgorithm` rejects with `INVALID_ARGUMENT`, before any connection is opened.
- `hostKeyAlgorithm` selects the expected server host key algorithm: `'ssh-ed25519'` (default), `'ecdsa-sha2-nistp384'`, or `'rsa-sha2-512'`. Omitting it negotiates `ssh-ed25519` so existing Ed25519 host key pins stay valid.
- `session.kex` returns the negotiated key exchange algorithm.
- `session.closed` is a `Promise<SshError | null>` that never rejects: it resolves to `null` after a local `close()` or `destroy()`, or to an `SshError` (`CONNECTION_LOST`) if the session ends unexpectedly.
- `session.exec(command, { input, maxOutputBytes, pty, signal })` runs a command to completion and resolves to `{ stdout, stderr, exitCode, signal, truncated }`. Non-zero exit codes resolve rather than reject. `input` may be a `string`, `Uint8Array`, or `Readable` (when omitted, stdin closes immediately). Once the command starts, it owns the input stream and destroys it on exit, even if it did not read it all. `maxOutputBytes` caps stdout and stderr individually and sets `truncated: true` if output was dropped. `exitCode: null` (with `signal: null`) means the outcome is unknown, such as when the session dropped.
- `session.spawn(command, { pty, signal })` starts a command and returns a `Channel`. Pass `pty: { rows, cols }` to allocate an `xterm-256color` pseudo-terminal.
- `session.openUnixSocket(path, { signal })` opens a `Channel` to a Unix socket on the server, such as `/var/run/docker.sock`.
- `session.openTcpSocket(host, port, { sourceAddress, sourcePort, signal })` opens a `Channel` to a TCP destination from the SSH server. The optional source address and port default to `127.0.0.1` and `0`.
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

For the supported subset of `ssh2`, import `Client` from `@tenkaicloud/ssh/ssh2`. Use this module's `Channel` and `ChannelCallback` types rather than `@types/ssh2`, which describes a wider API.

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

`client.connect()`, `exec(command, [options], callback)`, `forwardOut(srcIP, srcPort, dstHost, dstPort, callback)`, `openssh_forwardOutStreamLocal(path, callback)`, `end()` and `destroy()` return the client for chaining. Check the callback error before using its channel. The client also exposes `kex` and supports `channel.setWindow(rows, cols)`. Unlike `connect()`, `client.connect()` throws `INVALID_KEY` or `INVALID_ARGUMENT` synchronously before connecting.

### HTTPS over SSH

`client.forwardOut` and `session.openTcpSocket` ask the SSH server to open a TCP connection (`direct-tcpip`). The server resolves the destination, so `127.0.0.1` refers to the server itself. The source IP address (IPv4 or IPv6) and port describe the originator to the server. They do not bind a local port. Ports must be integers from 1 to 65535, or 0 for an unknown source port.

OpenSSH must allow local forwarding (`AllowTcpForwarding local` or `yes`). The account and key must permit forwarding to the destination, including any `PermitOpen` restrictions. The server must be able to reach the service.

Each call opens one `Channel` (a Node.js `Duplex`) on the existing session. For HTTPS, let Node verify the service certificate independently of the SSH host key. Pass the service's DNS name as `servername` even when forwarding to an IP address. For example, after the client's `ready` event:

```ts
import { readFileSync } from 'node:fs';
import https from 'node:https';
import { text } from 'node:stream/consumers';
import tls from 'node:tls';

const ca = readFileSync('service-ca.pem');
const body = await new Promise<string>((resolve, reject) => {
	client.forwardOut('127.0.0.1', 0, '127.0.0.1', 8443, (error, socket) => {
		if (error) return reject(error);
		const createConnection = () => tls.connect({ socket, servername: 'service.example.com', ca });
		https
			.get('https://service.example.com:8443/health', { createConnection }, (res) => {
				text(res).then(resolve, reject);
			})
			.on('error', reject);
	});
});
console.log(body);
```

If the destination refuses the connection or the SSH server disallows forwarding, the open fails with `CHANNEL_FAILED`. The SSH session stays usable. Call `channel.end()` to finish writing while still reading the response, or `channel.destroy()` to close both sides. On the Promise API, aborting `signal` cancels a pending open or destroys the open channel.

### Reading forwarded TCP and Unix sockets

Only a remote SSH EOF ends a socket read cleanly. **Change for Unix socket users:** `openUnixSocket` and `openssh_forwardOutStreamLocal` now report interrupted reads just like TCP sockets. Attach an `error` listener as soon as the channel opens, or use `pipeline()` or async iteration and handle rejection. For HTTP and HTTPS, keep handling request errors until the body finishes. A response delimited by connection close can report `complete` even when the request failed.

Pausing one channel does not throttle the server. The binding keeps draining it so other channels can progress. If the unread queue exceeds `maxUnreadBytes` (64 MiB by default), the socket emits `CHANNEL_OVERFLOW`. Before EOF, a lost session emits `CONNECTION_LOST` and a remote channel close emits `CHANNEL_FAILED`.

Closing the session locally, destroying or disposing of the channel, or aborting an open socket closes it without emitting `error` or faking `end`. An unfinished read rejects with `ERR_STREAM_PREMATURE_CLOSE`. Calling `channel.end()` only finishes writing and still allows a response.

A plain `pipe()` does not propagate errors or local destruction. Use `await pipeline(channel, destination)` from `node:stream/promises` for a one-way transfer. For a bidirectional tunnel to a connected TCP socket, reset the peer on any premature close, including local cancellation:

```ts
channel.on('error', console.error);
channel.on('close', () => {
	if (!channel.readableEnded && !peer.destroyed) peer.resetAndDestroy();
});
peer.on('error', () => channel.destroy());
peer.pipe(channel).pipe(peer);
```

## Scope and limitations

This package is the SSH client of [Tenkai](https://tenkai.cloud), which uses it to run commands and reach the Docker socket on the servers it manages. Its scope is what Tenkai needs, and it stays that way: support for other keys, authentication methods, platforms or protocols is out of scope, so please do not open issues or pull requests to add them. Bug reports and fixes within this scope are welcome.

In practice:

- **Keys:** Unencrypted OpenSSH Ed25519 and ECDSA P-384 user keys. Passing any other user key format (including RSA, ECDSA P-256/P-521, or encrypted keys) fails with `INVALID_KEY` before opening a connection. Server host keys support `ssh-ed25519` (default), `ecdsa-sha2-nistp384`, and `rsa-sha2-512` via `hostKeyAlgorithm`.
- **Authentication:** Public-key authentication only. No password, keyboard-interactive, or SSH agent authentication.
- **Key exchange:** A hybrid post-quantum key exchange and strict key exchange (the Terrapin mitigation) are both required. Servers without them are refused with `WEAK_KEX`.
- **Omitted features:** No SFTP, no reverse TCP forwarding, no SSH agent, and no Windows support.

## Differences from ssh2

- **Host verification is always required.** Provide either `hostKeyFingerprint` or `hostVerifier`. `hostVerifier(key)` receives the server's negotiated host key as a `Buffer` in SSH wire format and trusts the server only if it returns `true` synchronously. Any other value (including a Promise) or a thrown exception refuses the server with `HOST_KEY_REJECTED` (preserving any thrown error on `error.cause`). Verification runs on the first key exchange only, matching OpenSSH and ssh2.
- **Unread channels close instead of throttling.** A channel nobody reads never blocks other channels on the same session. If unread stdout, or unread stderr, exceeds `maxUnreadBytes` (default `64 MiB`, in bytes, or in characters on a `stderr` given `setEncoding()`), the channel closes with `exitCode: null` (`close(null)`) and `channel.endReason === 'overflow'`.
- **`exitCode: null` / `close(null)` means the result is unknown.** `'close'` fires once with `(exitCode, signal)`. On a clean shutdown it follows `'end'`. A `null` exit code (with a `null` signal) means the command's outcome is unknown: the session dropped, the channel was destroyed, or unread output exceeded `maxUnreadBytes`.
- **Resource lifetime.** `Session` and `Channel` support `await using` (`Symbol.asyncDispose`). If you do not use `await using`, call `close()` or `destroy()` explicitly: an open session holds Node's event loop until closed, and an unclosed channel stays open until its command or session ends.

## Error codes

All errors are instances of `SshError` with a `code` property:

| Code                    | Meaning                                                                                                                                                                                                 |
| ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `CONNECT_FAILED`        | TCP connection, socket handoff, or protocol handshake failed                                                                                                                                            |
| `HANDSHAKE_TIMEOUT`     | Connection or authentication exceeded `readyTimeout` (`level: 'client-timeout'`)                                                                                                                        |
| `HOST_KEY_REJECTED`     | Host key did not match `hostKeyFingerprint` or was rejected by `hostVerifier`                                                                                                                           |
| `CLIENT_AUTHENTICATION` | Server rejected the user key (`level: 'client-authentication'`)                                                                                                                                         |
| `WEAK_KEX`              | Server offers no hybrid post-quantum key exchange, or no strict key exchange                                                                                                                            |
| `INVALID_KEY`           | Private key is missing, malformed, encrypted, or neither Ed25519 nor ECDSA P-384 (rejected by `connect()` or thrown synchronously by `Client.connect()` before connecting)                              |
| `INVALID_ARGUMENT`      | Invalid TCP destination host, source IP address, port, or `hostKeyAlgorithm` (an invalid `hostKeyAlgorithm` is rejected by `connect()` or thrown synchronously by `Client.connect()` before connecting) |
| `KEY_GENERATION_FAILED` | `generateEd25519KeyPair()` or `generateEcdsaP384KeyPair()` could not generate or encode the key pair                                                                                                    |
| `ABORTED`               | Operation was cancelled (`name: 'AbortError'`)                                                                                                                                                          |
| `CHANNEL_FAILED`        | Server refused to open a channel, allocate a PTY, or start a command, or closed a forwarded channel without EOF                                                                                         |
| `CHANNEL_OVERFLOW`      | Unread TCP or Unix socket data exceeded `maxUnreadBytes`                                                                                                                                                |
| `CONNECTION_LOST`       | Session ended while opening or using a channel                                                                                                                                                          |
| `NOT_CONNECTED`         | `@tenkaicloud/ssh/ssh2` `Client` method was called before `'ready'` or without an active session                                                                                                        |

## Development and testing

Building from source requires a Rust toolchain. Running the test suite requires Docker and `ssh-keygen`.

```sh
yarn install
yarn build
cargo test --locked           # checks key decoding and OpenSSH key encoding against ssh-keygen
eval "$(test/start-sshd.sh)"   # starts OpenSSH in Docker (default debian:12; BASE=debian:13 for ML-KEM)
yarn test
yarn typecheck
yarn lint
```

## License

MIT
