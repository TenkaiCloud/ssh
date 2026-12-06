# @tenkai/ssh

An SSH client for Node.js with hybrid post-quantum key exchange, built on [russh](https://github.com/Eugeny/russh). Its `Client` matches the shape of [ssh2](https://github.com/mscdex/ssh2) for executing commands, opening pseudo-terminals, and forwarding Unix sockets.

## Post-quantum key exchange

The client negotiates the hybrid post-quantum key exchange supported by the server:

| Server | Key exchange |
| --- | --- |
| OpenSSH 9.9 and later (e.g. Debian 13) | `mlkem768x25519-sha256` |
| OpenSSH 9.0 to 9.8 (e.g. Debian 12, Ubuntu 24.04) | `sntrup761x25519-sha512` |

Both exchanges are hybrid: X25519 remains in the handshake, so the session stays protected by classical X25519 even if the post-quantum half is ever broken.

## Prerelease status

Versions are published under the `next` dist-tag because some of russh's dependencies are still release candidates, including `sntrup-kem`, which is unaudited. Because the key exchange stays hybrid with X25519, a weakness in the post-quantum primitive does not weaken the classical exchange.

## Install

Requires Node.js 20 or later.

```sh
npm install @tenkai/ssh@next
```

Prebuilt native binaries are included for:

- Linux x64 and arm64 (glibc 2.17+ and musl)
- macOS x64 and arm64

No Rust toolchain is needed to install or run the package.

## Usage

```js
const { readFileSync } = require('node:fs');
const { Client } = require('@tenkai/ssh');

const client = new Client();

client.on('ready', () => {
	console.log('kex:', client.kex); // e.g. mlkem768x25519-sha256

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

client.on('error', (error) => {
	console.error(error.code, error.message);
});

client.connect({
	host: 'server.example.com',
	port: 22,
	username: 'deploy',
	privateKey: readFileSync('/home/deploy/.ssh/id_ed25519'),
	hostKeyFingerprint: 'SHA256:...', // as printed by `ssh-keygen -lf`
});
```

Other supported operations:

- **Pseudo-terminals:** `client.exec(command, { pty: { rows, cols } }, callback)` opens an `xterm-256color` PTY; `channel.setWindow(rows, cols)` resizes it.
- **Remote Unix sockets:** `client.openssh_forwardOutStreamLocal('/var/run/docker.sock', callback)` opens a `Duplex` stream to a Unix socket on the server.
- **Custom TCP sockets:** `client.connect({ sock, ... })` takes an unread Node.js `net.Socket` (connecting or connected) if you need custom DNS lookup or address filtering. The client duplicates the file descriptor and destroys the Node socket.
- **Closing a session:** `client.end()` disconnects politely and cuts the connection after 2 seconds if the server does not answer. `client.destroy()` cuts the connection immediately and emits `'close'` with no `'error'`.

## Scope and limitations

This package is intentionally narrow:

- **Keys:** Unencrypted OpenSSH Ed25519 user keys and Ed25519 host keys only. Passing any other key format (including RSA, ECDSA, or encrypted keys) throws `INVALID_KEY` synchronously from `connect()`, before opening a connection.
- **Authentication:** Public-key authentication only. No password, keyboard-interactive, or SSH agent authentication.
- **Key exchange:** Strict key exchange (the Terrapin mitigation) is required. Servers that do not advertise it (such as unpatched OpenSSH before 9.6) are refused with `WEAK_KEX`.
- **Omitted features:** No SFTP, no TCP port forwarding, no SSH agent, and no Windows support.

## Differences from ssh2

- **Host verification is always required.** Provide either `hostKeyFingerprint` or `hostVerifier`. `hostVerifier(key)` receives the server's Ed25519 host key as a `Buffer` in SSH wire format and trusts the server only if it returns `true` synchronously. Any other value (including a Promise) or a thrown exception refuses the server with `HOST_KEY_REJECTED` (preserving any thrown error on `error.cause`). Verification runs on the first key exchange only, matching OpenSSH and ssh2.
- **Unread channels close instead of throttling.** A channel nobody reads never blocks other channels on the same connection. If unread stdout and stderr combined exceed `maxUnreadBytes` (default `64 MiB`), the channel closes with `close(null)` and `channel.endReason === 'overflow'`.
- **`close(null)` means the result is unknown.** `'close'` fires once, after `'end'`, with `(code, signal)`. A `null` exit code (with a `null` signal) means the outcome is unknown: the session dropped, the channel was destroyed, or unread output exceeded `maxUnreadBytes`.
- **Destroy what you open.** A channel ends when its command exits, when you call `channel.destroy()`, or when its session ends. Dropping references to a channel without destroying it leaves it open until the session closes.

## Error codes

All errors are instances of `SshError` with a `code` property:

| Code | Meaning |
| --- | --- |
| `CONNECT_FAILED` | TCP connection, socket handoff, or protocol handshake failed |
| `HANDSHAKE_TIMEOUT` | Connection or authentication exceeded `readyTimeout` (`level: 'client-timeout'`) |
| `HOST_KEY_REJECTED` | Host key did not match `hostKeyFingerprint` or was rejected by `hostVerifier` |
| `CLIENT_AUTHENTICATION` | Server rejected the user key (`level: 'client-authentication'`) |
| `WEAK_KEX` | Server does not support strict key exchange |
| `INVALID_KEY` | Private key is missing, malformed, encrypted, or not Ed25519 (thrown synchronously by `connect()`) |
| `ABORTED` | Operation was cancelled (`name: 'AbortError'`) |
| `CHANNEL_FAILED` | Server refused to open a channel, allocate a PTY, or start the command |
| `CONNECTION_LOST` | Session ended while opening or using a channel |
| `NOT_CONNECTED` | Operation was called before `'ready'` or without an active session |

## Development and testing

Building from source requires a Rust toolchain. Running the test suite requires Docker.

```sh
npm ci
npm run build
eval "$(test/start-sshd.sh)"   # starts OpenSSH in Docker (default debian:12; BASE=debian:13 for ML-KEM)
npm test
```

## License

MIT
