// @tenkai/ssh: an SSH client with post-quantum key exchange, over russh, shaped like ssh2's `Client` so it
// replaces it without changing its callers.
//
// What it keeps from ssh2:
// - `connect(config)` takes the socket SshClient opened with its own `lookup` (address checks, the next address on
//   failure), and the time of that lookup counts in `readyTimeout`; without `sock`, the binding opens the TCP
//   connection to `host` and `port` (default 22) itself;
// - a key it cannot use throws from `connect()`, before any connection: unencrypted Ed25519 keys only;
// - `hostVerifier(key)` is called with the host key in SSH wire format, and must return `true`, synchronously, to
//   trust it. Anything else, a promise included, or a throw, refuses the Server;
// - errors: `level: 'client-authentication'` for a refused key, ssh2's messages for a host key and a timeout;
// - a channel emits 'data', `stderr` 'data', 'exit', and 'close' with the exit code (null when none came);
// - 'error' then 'close' on the connection when the session ends badly after `ready`; only 'close' after `destroy()`.
//
// What it does not keep: a channel nobody reads is closed once it holds `maxUnreadBytes` (64 MiB) of output,
// with `close(null)` and `endReason === 'overflow'`, where ssh2 would slow the Server down. A channel ends when its
// command ends or when it is destroyed: a channel dropped without either stays open until its session ends.
// Linux and macOS only: the socket's descriptor is read from Node's `sock._handle.fd`.
const { EventEmitter } = require('node:events');
const net = require('node:net');
const { Duplex, PassThrough } = require('node:stream');
const native = require('../native.js');


/**
 * Every failure of this package: `code` is one of CONNECT_FAILED, HANDSHAKE_TIMEOUT, HOST_KEY_REJECTED,
 * CLIENT_AUTHENTICATION, WEAK_KEX, INVALID_KEY, ABORTED, CHANNEL_FAILED, CONNECTION_LOST or NOT_CONNECTED.
 */
class SshError extends Error {
	constructor(code, message, options) {
		super(message, options);
		this.code = code;
	}
}

/** Moves the code that leads a native error message to `error.code`, keeping the original as `cause`. */
function typed(error) {
	const match = /^([A-Z_]+): ([\s\S]*)$/u.exec(error?.message ?? '');
	if (!match) return error;
	const typedError = new SshError(match[1], match[2], { cause: error.cause });
	if (typedError.code === 'CLIENT_AUTHENTICATION') typedError.level = 'client-authentication';
	if (typedError.code === 'HANDSHAKE_TIMEOUT') typedError.level = 'client-timeout';
	if (typedError.code === 'ABORTED') typedError.name = 'AbortError';
	return typedError;
}

/**
 * Hands `sock`, a TCP socket of Node, to the binding once it connects: a native `Socket` that owns a duplicate of
 * its descriptor. Fails when `signal` aborts or `timeoutMs` passes first (0 waits without limit), and always
 * destroys the Node socket.
 */
async function socketOf(sock, { timeoutMs, signal }) {
	try {
		if (signal?.aborted) throw typed(new Error('ABORTED: SSH operation aborted'));
		if (sock.destroyed) throw typed(new Error('CONNECT_FAILED: The socket is closed'));
		// Node starts reading a socket once it connects unless it is paused; the SSH banner must stay in the kernel
		// for the binding to read it.
		sock.pause();
		await new Promise((resolve, reject) => {
			if (!sock.connecting) return resolve();
			const settle = (error) => {
				clearTimeout(timer);
				signal?.removeEventListener('abort', onAbort);
				sock.off('connect', onConnect).off('error', onError).off('close', onClose);
				error ? reject(error) : resolve();
			};
			const onConnect = () => settle();
			const onError = (error) => settle(typed(new Error(`CONNECT_FAILED: ${error.message}`, { cause: error })));
			const onClose = () => settle(typed(new Error('CONNECT_FAILED: The socket closed before it connected')));
			const onAbort = () => settle(typed(new Error('ABORTED: SSH operation aborted')));
			const timer = timeoutMs > 0
				? setTimeout(() => settle(typed(new Error('HANDSHAKE_TIMEOUT: Timed out while waiting for handshake'))), timeoutMs)
				: undefined;
			signal?.addEventListener('abort', onAbort, { once: true });
			sock.once('connect', onConnect).once('error', onError).once('close', onClose);
		});
		if (sock.readableLength > 0) throw typed(new Error('CONNECT_FAILED: Node already read from the socket'));
		const fd = sock._handle?.fd;
		if (!Number.isInteger(fd) || fd < 0) {
			throw typed(new Error('CONNECT_FAILED: Only a TCP socket of Node on Linux or macOS can be handed over'));
		}
		// Duplicated synchronously, so JS cannot close or reuse the number first.
		return native.duplicateSocket(fd);
	} finally {
		sock.destroy();
	}
}

/** The private key as the binding takes it, checked before any connection; the key never reaches a message. */
function privateKeyOf(key) {
	if (typeof key !== 'string' && !(key instanceof Uint8Array)) {
		throw typed(new Error('INVALID_KEY: The private key must be a string or a Buffer'));
	}
	const text = typeof key === 'string' ? key : Buffer.from(key.buffer, key.byteOffset, key.byteLength).toString('utf8');
	try {
		native.checkPrivateKey(text);
	} catch (error) {
		throw typed(error);
	}
	return text;
}

/**
 * ssh2's `hostVerifier`, made safe for the binding: only a synchronous `true` trusts the Server. A throw is kept in
 * `failure.error` and refuses the Server, so it reaches the 'error' event instead of escaping as an uncaught one.
 */
function hostVerifierOf(verify, failure) {
	return (key) => {
		try {
			const answer = verify(key);
			if (answer === true) return true;
			if (typeof answer?.then === 'function') {
				answer.then(undefined, () => {});
				failure.error = new Error('hostVerifier must answer synchronously');
			}
			return false;
		} catch (error) {
			failure.error = error;
			return false;
		}
	};
}

/**
 * A channel as ssh2 hands it over. The binding drains the channel as data arrives, so this stream pushes each
 * event at once and ignores `push()` returning false: like every Tenkai consumer of ssh2, the readers read in
 * flowing mode, and a channel that nobody reads must not hold the session (see lib.rs).
 *
 * The binding ends a channel once (`ended()`), and this stream follows that end: 'close' comes exactly once,
 * after the last event, with the exit code or null. `endReason` tells why: `closed` by the Server, `destroyed`
 * here, `overflow` when its unread output passed the limit, or `session` when the connection ended. An overflow
 * closes with a null exit code, as a lost connection does: the command may have run, its result is unknown.
 */
class Channel extends Duplex {
	#channel;
	#exitCode = null;
	#exitSignal = null;
	#pumping = false;
	#eof = false;
	/** Set once the binding ended the channel: the pump then reads the rest without waiting for the reader. */
	#ended = false;
	/** The binding's one reason, asked once: the end waits for it, so `read()` and `ended()` cannot race. */
	#reason;
	#closeEmitted = false;
	endReason = null;

	constructor(channel) {
		super({ allowHalfOpen: true, emitClose: false, autoDestroy: false });
		this.#channel = channel;
		// A stream, as ssh2's: error output sent before a listener attaches waits for it.
		this.stderr = new PassThrough();
		// Error output waiting for its reader holds the pump as stdout does, so it stays in the binding's count.
		this.stderr.on('drain', () => {
			if (this.readableLength < this.readableHighWaterMark) this.#pump();
		});
		this.#reason = channel.ended();
		this.#reason.then((reason) => {
			this.endReason = reason;
			this.#ended = true;
			this.#pump();
		});
		this.#pump();
	}

	/**
	 * Moves events from the binding while the readable wants more. When it is full, the events wait in the binding's
	 * queue, which counts their bytes and closes the channel past its limit: the session itself never waits. Past
	 * the EOF, or once the channel ended, nothing waits for the reader: the remaining events are only an exit status.
	 */
	async #pump() {
		if (this.#pumping || this.#closeEmitted) return;
		this.#pumping = true;
		for (;;) {
			const batch = await this.#channel.read().catch(() => []);
			if (batch.length === 0) break;
			let full = false;
			for (const event of batch) {
				// Output of a channel destroyed here, or that overflowed, is dropped: nobody waits for it any more.
				const dropped = this.destroyed || this.endReason === 'overflow';
				if (event.data && !this.#eof && !dropped) full = !this.push(event.data) || full;
				if (event.stderr && !dropped) full = !this.stderr.write(event.stderr) || full;
				if (event.eof && !this.#eof) {
					this.#eof = true;
					if (!this.destroyed) this.push(null);
				}
				// A channel destroyed here reports no exit: its result is unknown to whoever destroyed it.
				if (dropped) continue;
				if (event.exitCode != null) {
					this.#exitCode = event.exitCode;
					this.emit('exit', event.exitCode);
				}
				if (event.exitSignal != null) {
					this.#exitSignal = `SIG${event.exitSignal}`;
					this.emit('exit', null, this.#exitSignal);
				}
			}
			if (full && !this.#eof && !this.#ended) {
				this.#pumping = false;
				return;
			}
		}
		// The queue is empty once the channel ended; the reason decides how 'close' comes.
		this.endReason = await this.#reason;
		this.#pumping = false;
		this.#finish();
	}

	/** As ssh2: the readable ends ('end' once read), the writable ends, then 'close' with the exit code, once. */
	#finish() {
		if (this.#closeEmitted) return;
		this.#closeEmitted = true;
		if (!this.#eof && !this.destroyed) {
			this.#eof = true;
			this.push(null);
		}
		// An overflow dropped output, and a destroy stopped listening: the result is unknown, whatever came before.
		const unknown = this.destroyed || this.endReason === 'overflow';
		this.stderr.end();
		const close = () => {
			if (!this.writableEnded && !this.destroyed) Duplex.prototype.end.call(this);
			this.emit('close', unknown ? null : this.#exitCode, unknown ? null : this.#exitSignal);
		};
		// As ssh2, 'close' follows 'end', even for a reader that resumes late: its output waits in the readable.
		// A destroyed stream never emits 'end', and an overflowed one dropped its output: neither waits.
		if (this.destroyed || this.readableEnded || this.endReason === 'overflow') return setImmediate(close);
		let done = false;
		const once = () => {
			if (done) return;
			done = true;
			setImmediate(close);
		};
		this.once('end', once);
		// The reader may destroy the stream before it reads the end.
		this.#destroyedWhileEnding = once;
	}

	#destroyedWhileEnding = null;

	_read() {
		if (!this.stderr.writableNeedDrain) this.#pump();
	}

	// As ssh2: a write after the channel closed is dropped without an error, also once its writable ended.
	write(chunk, encoding, callback) {
		if (this.#closeEmitted || this.writableEnded || this.destroyed) {
			const done = typeof encoding === 'function' ? encoding : callback;
			if (done) process.nextTick(done);
			return false;
		}
		return super.write(chunk, encoding, callback);
	}

	// As ssh2: a write on a channel that closed, or on a lost connection, is dropped without an error. The channel's
	// 'close' already tells the reader, and a command that exits before reading all its input is not a failure.
	_write(chunk, _encoding, callback) {
		this.#channel.write(chunk).then(() => callback(), () => callback());
	}

	_final(callback) {
		this.#channel.eof().then(() => callback(), () => callback());
	}

	// The binding ends the channel; `ended()` then drives the one 'close'.
	_destroy(error, callback) {
		this.#destroyedWhileEnding?.();
		this.stderr.destroy();
		this.#channel.close().catch(() => {});
		callback(error);
	}

	/** ssh2's order: rows, columns, height, width. */
	setWindow(rows, columns) {
		this.#channel.resize(columns, rows).catch(() => {});
	}
}

class Client extends EventEmitter {
	/** Holds Node's event loop from `connect()` to 'close', as ssh2's socket does: native promises do not. */
	#hold = null;
	#session = null;
	/** `session.closed()`, asked once: the connection's 'error' and 'close' come from it. */
	#sessionEnd = null;
	#cancel = null;
	#abort = null;
	#closed = false;

	connect(config) {
		// As ssh2: a key it cannot use throws here, before any connection.
		const privateKey = privateKeyOf(config.privateKey);
		const started = Date.now();
		const readyTimeout = config.readyTimeout ?? 20_000;
		// A connection connects again after it closed, as ssh2's does.
		this.#session = null;
		this.#sessionEnd = null;
		this.#closed = false;
		clearInterval(this.#hold);
		this.#hold = setInterval(() => {}, 1 << 30);
		const cancel = (this.#cancel = new native.Cancellation());
		const abort = (this.#abort = new AbortController());
		const verifierFailure = {};
		const start = async () => {
			const socket = config.sock ? await socketOf(config.sock, { timeoutMs: readyTimeout, signal: abort.signal }) : undefined;
			const options = {
				host: config.host,
				port: config.port ?? 22,
				username: config.username,
				privateKey,
				hostKeyFingerprint: config.hostKeyFingerprint,
				keepaliveIntervalMs: config.keepaliveInterval ?? 10_000,
				keepaliveCountMax: config.keepaliveCountMax ?? 3,
				readyTimeoutMs: readyTimeout === 0 ? 0 : Math.max(1, readyTimeout - (Date.now() - started)),
				maxUnreadBytes: config.maxUnreadBytes,
			};
			const verifier = config.hostVerifier ? hostVerifierOf(config.hostVerifier, verifierFailure) : undefined;
			return native.connect(options, socket, verifier, cancel);
		};
		// Events leave the promise chain, so a listener that throws is an uncaught exception, as with ssh2.
		start().then(
			(session) => {
				if (this.#closed || abort.signal.aborted) return session.destroy();
				this.#session = session;
				this.#sessionEnd = session.closed();
				this.#sessionEnd.then((reason) =>
					setImmediate(() => {
						if (reason) this.emit('error', new Error(reason));
						this.#emitClose();
					}),
				);
				setImmediate(() => this.emit('ready'));
			},
			(error) =>
				setImmediate(() => {
					if (this.#closed) return;
					const failure = typed(error);
					if (verifierFailure.error) failure.cause = verifierFailure.error;
					this.emit('error', failure);
					this.#emitClose();
				}),
		);
	}

	/** The key exchange the session negotiated, such as `mlkem768x25519-sha256`; null before 'ready'. */
	get kex() {
		return this.#session?.kex ?? null;
	}

	#emitClose() {
		if (this.#closed) return;
		this.#closed = true;
		clearInterval(this.#hold);
		this.emit('close');
	}

	exec(command, options, callback) {
		if (typeof options === 'function') [options, callback] = [{}, options];
		const pty = options?.pty ? { columns: options.pty.cols ?? 80, rows: options.pty.rows ?? 24 } : undefined;
		this.#open(() => this.#session.openExec(command, pty), callback);
	}

	openssh_forwardOutStreamLocal(socketPath, callback) {
		this.#open(() => this.#session.openStreamLocal(socketPath), callback);
	}

	#open(open, callback) {
		if (!this.#session) return process.nextTick(callback, new SshError('NOT_CONNECTED', 'Not connected'));
		const sessionEnd = this.#sessionEnd;
		open().then(
			(channel) => setImmediate(callback, undefined, new Channel(channel)),
			async (error) => {
				const failure = typed(error);
				// As ssh2: the connection reports its end, which the same promise drives, before a channel it refused.
				if (failure.code === 'CONNECTION_LOST') {
					let timer;
					await Promise.race([sessionEnd, new Promise((resolve) => (timer = setTimeout(resolve, 1000).unref()))]);
					clearTimeout(timer);
				}
				setImmediate(callback, failure);
			},
		);
	}

	end() {
		if (!this.#session) return this.destroy();
		this.#session.close();
	}

	destroy() {
		this.#abort?.abort();
		this.#cancel?.cancel();
		this.#session?.destroy();
		if (!this.#session) this.#emitClose();
	}
}

module.exports = { Client, Channel, SshError };
