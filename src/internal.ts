import { Duplex, Readable } from 'node:stream';
import * as native from '../native.js';
// What both APIs of @tenkaicloud/ssh share: errors, the hand-over of a socket, the checks of a key and of a host
// verifier, and the channel stream over the binding. Not part of the public API.
import type { Socket } from 'node:net';

export { native };

const codes = [
	'CONNECT_FAILED',
	'HANDSHAKE_TIMEOUT',
	'HOST_KEY_REJECTED',
	'CLIENT_AUTHENTICATION',
	'WEAK_KEX',
	'INVALID_KEY',
	'INVALID_ARGUMENT',
	'KEY_GENERATION_FAILED',
	'ABORTED',
	'CHANNEL_FAILED',
	'CHANNEL_OVERFLOW',
	'CONNECTION_LOST',
	'NOT_CONNECTED',
] as const;

export type SshErrorCode = (typeof codes)[number];

function isSshErrorCode(value: string): value is SshErrorCode {
	return codes.some((code) => code === value);
}

/** Every failure of this package. An `ABORTED` one is named `AbortError`, as an aborted fetch is. */
export class SshError extends Error {
	readonly code: SshErrorCode;
	/** As ssh2: `client-authentication` for a refused key, `client-timeout` for a handshake timeout. */
	readonly level?: 'client-authentication' | 'client-timeout';

	constructor(code: SshErrorCode, message: string, options?: ErrorOptions) {
		super(message, options);
		this.code = code;
		this.name = code === 'ABORTED' ? 'AbortError' : 'SshError';

		if (code === 'CLIENT_AUTHENTICATION') {
			this.level = 'client-authentication';
		}

		if (code === 'HANDSHAKE_TIMEOUT') {
			this.level = 'client-timeout';
		}
	}
}

export const aborted = () => new SshError('ABORTED', 'SSH operation aborted');

/** The binding's errors lead their message with a code, `CODE: reason`: this moves it to an `SshError`. */
// oxlint-disable-next-line anti-slop/no-unknown-parameters -- takes whatever a `catch` or a rejection received.
export function typed(error: unknown): Error {
	if (!(error instanceof Error)) {
		return new Error(String(error));
	}

	const match = /^([A-Z_]+): ([\s\S]*)$/u.exec(error.message);

	if (!match?.[1] || !isSshErrorCode(match[1])) {
		return error;
	}

	return new SshError(match[1], match[2] ?? '', { cause: error.cause });
}

/** Node's descriptor of a socket. Node has no public API for it, so this reads its private `_handle`. */
// oxlint-disable anti-slop/no-reflect-get, anti-slop/no-runtime-typeof -- reads Node's private, untyped `_handle`.
function descriptorOf(sock: Socket): number | undefined {
	const handle: unknown = Reflect.get(sock, '_handle');
	const fd: unknown = handle && typeof handle === 'object' ? Reflect.get(handle, 'fd') : undefined;

	return typeof fd === 'number' && Number.isInteger(fd) && fd >= 0 ? fd : undefined;
}
// oxlint-enable anti-slop/no-reflect-get, anti-slop/no-runtime-typeof

/**
 * Hands `sock`, a TCP socket of Node, to the binding once it connects: a native `Socket` that owns a duplicate of
 * its descriptor. Fails when `signal` aborts or `timeoutMs` passes first (0 waits without limit), and always
 * destroys the Node socket.
 */
export async function socketOf(sock: Socket, timeoutMs: number, signal?: AbortSignal): Promise<native.Socket> {
	try {
		if (signal?.aborted) {
			throw aborted();
		}

		if (sock.destroyed) {
			throw new SshError('CONNECT_FAILED', 'The socket is closed');
		}

		// Node starts reading a socket once it connects unless it is paused; the SSH banner must stay in the kernel
		// for the binding to read it.
		sock.pause();

		if (sock.connecting) {
			await connected(sock, timeoutMs, signal);
		}

		if (sock.readableLength > 0) {
			throw new SshError('CONNECT_FAILED', 'Node already read from the socket');
		}

		const fd = descriptorOf(sock);

		if (fd === undefined) {
			throw new SshError('CONNECT_FAILED', 'Only a TCP socket of Node on Linux or macOS can be handed over');
		}

		// Duplicated synchronously, so JS cannot close or reuse the number first.
		return native.duplicateSocket(fd);
	} finally {
		sock.destroy();
	}
}

function connected(sock: Socket, timeoutMs: number, signal?: AbortSignal) {
	return new Promise<void>((resolve, reject) => {
		const settle = (error?: Error) => {
			clearTimeout(timer);
			signal?.removeEventListener('abort', onAbort);
			sock.off('connect', onConnect).off('error', onError).off('close', onClose);

			if (error) {
				reject(error);
			} else {
				resolve();
			}
		};

		const onConnect = () => settle();
		const onError = (error: Error) => settle(new SshError('CONNECT_FAILED', error.message, { cause: error }));
		const onClose = () => settle(new SshError('CONNECT_FAILED', 'The socket closed before it connected'));
		const onAbort = () => settle(aborted());

		const timer =
			timeoutMs > 0
				? setTimeout(
						() => settle(new SshError('HANDSHAKE_TIMEOUT', 'Timed out while waiting for handshake')),
						timeoutMs,
					)
				: undefined;

		signal?.addEventListener('abort', onAbort, { once: true });
		sock.once('connect', onConnect).once('error', onError).once('close', onClose);
	});
}

const hostKeyAlgorithms = ['ssh-ed25519', 'ecdsa-sha2-nistp384', 'rsa-sha2-512'] as const;

export type HostKeyAlgorithm = (typeof hostKeyAlgorithms)[number];

/** Validates `hostKeyAlgorithm` before connecting, defaulting to `'ssh-ed25519'`. */
export function hostKeyAlgorithmOf(algorithm: HostKeyAlgorithm | undefined): HostKeyAlgorithm {
	if (algorithm === undefined) {
		return 'ssh-ed25519';
	}

	if (!hostKeyAlgorithms.includes(algorithm)) {
		throw new SshError(
			'INVALID_ARGUMENT',
			'The host key algorithm must be ssh-ed25519, ecdsa-sha2-nistp384, or rsa-sha2-512',
		);
	}

	return algorithm;
}

/** The private key as the binding takes it, checked before any connection; the key never reaches a message. */
export function privateKeyOf(key: string | Uint8Array): string {
	// oxlint-disable-next-line anti-slop/no-runtime-typeof -- the key comes from callers in JavaScript too.
	if (typeof key !== 'string' && !(key instanceof Uint8Array)) {
		throw new SshError('INVALID_KEY', 'The private key must be a string or a Buffer');
	}

	const text = !(key instanceof Uint8Array)
		? key
		: Buffer.from(key.buffer, key.byteOffset, key.byteLength).toString('utf8');

	try {
		native.checkPrivateKey(text);
	} catch (error) {
		throw typed(error);
	}

	return text;
}

export type HostVerifier = (key: Buffer) => boolean;

/** Where `hostVerifierOf` keeps what a verifier threw, for the connection error to carry it as its cause. */
export interface HostVerifierFailure {
	error?: unknown;
}

/**
 * `hostVerifier`, made safe for the binding: only a synchronous `true` trusts the Server. A throw is kept in
 * `failure.error` and refuses the Server, so the caller reports it instead of it escaping as an uncaught one.
 */
export function hostVerifierOf(verify: HostVerifier, failure: HostVerifierFailure): HostVerifier {
	return (key) => {
		try {
			const answer: unknown = verify(key);

			if (answer === true) {
				return true;
			}

			if (answer instanceof Promise) {
				answer.catch(() => {});
				failure.error = new Error('hostVerifier must answer synchronously');
			}

			return false;
		} catch (error) {
			failure.error = error;

			return false;
		}
	};
}

/** Holds Node's event loop while it lives, as an open socket does: the binding's promises do not. */
export class LoopHold {
	#timer: NodeJS.Timeout | undefined = setInterval(() => {}, 1 << 30);

	release() {
		clearInterval(this.#timer);
		this.#timer = undefined;
	}
}

/** What `Channel` reads from the binding. */
export type NativeChannel = Pick<
	native.SshChannel,
	'read' | 'ended' | 'write' | 'resize' | 'eof' | 'close' | 'maxUnreadBytes'
>;

/** How a command ended. `exitCode` and `signal` are null when the result is unknown. */
export interface Exit {
	exitCode: number | null;
	/** The signal that ended the command, such as `SIGKILL`. */
	signal: string | null;
}

export type EndReason = 'closed' | 'destroyed' | 'overflow' | 'session';

type WriteCallback = (error?: Error | null) => void;

/**
 * A channel: stdout is its readable side, stdin its writable side, and `stderr` a stream of its own.
 *
 * The binding drains the channel as data arrives, so this stream pushes each event at once and does not stop the
 * Server when `push()` returns false: a channel nobody reads must not hold the session. The binding counts what
 * waits unread and closes the channel past `maxUnreadBytes`.
 *
 * The binding ends a channel once (`ended()`). A clean 'close' follows 'end'. Forwarded sockets report an overflow
 * or session loss before EOF as an error. Commands report an unknown result with a null exit code and signal.
 */
export class Channel extends Duplex {
	/** Error output. Its `readableLength` is what waits unread, which the limit holds. */
	readonly stderr = new Readable({ read() {} });
	/** How the command ended, once the channel closed. Never rejects. */
	readonly exit: Promise<Exit>;
	/** Why the channel ended, once it did. */
	endReason: EndReason | null = null;
	#channel: NativeChannel;
	#socketSession?: Promise<SshError | null>;
	#exitCode: number | null = null;
	#exitSignal: string | null = null;
	#pumping = false;
	#eof = false;
	/** Set once the binding ended the channel: the pump then reads the rest without waiting for the reader. */
	#ended = false;
	/** The binding's one reason, asked once: the end waits for it, so `read()` and `ended()` cannot race. */
	#reason: Promise<string>;
	/** Set once the end started: 'close' then follows, after 'end' when the reader still has output to read. */
	#finishing = false;
	/** Set when unread error output passed the limit: the binding then reports a local close, read as an overflow. */
	#overflowed = false;
	#closeEmitted = false;
	#destroyedWhileEnding: (() => void) | null = null;

	constructor(channel: NativeChannel, socketSession?: Promise<SshError | null>) {
		super({ allowHalfOpen: true, emitClose: false, autoDestroy: false });
		this.#channel = channel;
		this.#socketSession = socketSession;
		this.exit = new Promise((resolve) => {
			this.once('close', (exitCode: number | null, signal: string | null) => resolve({ exitCode, signal }));
		});
		this.#reason = channel.ended();
		void this.#reason.then((reason) => {
			this.endReason = this.#overflowed ? 'overflow' : endReasonOf(reason);
			this.#ended = true;
			void this.#pump();
		});
		void this.#pump();
	}

	/**
	 * Moves events from the binding while the readable wants more. When it is full, the events wait in the binding's
	 * queue, which counts their bytes and closes the channel past its limit: the session itself never waits. Past
	 * the EOF, or once the channel ended, nothing waits for the reader: the remaining events are only an exit status.
	 */
	async #pump() {
		if (this.#pumping || this.#finishing) {
			return;
		}

		this.#pumping = true;

		for (;;) {
			const batch = await this.#channel.read().catch(() => []);

			if (batch.length === 0) {
				break;
			}

			let full = false;

			for (const event of batch) {
				full = this.#deliver(event) || full;
			}

			if (full && !this.#eof && !this.#ended) {
				this.#pumping = false;

				return;
			}
		}

		// The queue is empty once the channel ended; the reason decides how 'close' comes.
		const reason = await this.#reason;
		this.endReason = this.#overflowed ? 'overflow' : endReasonOf(reason);
		this.#pumping = false;
		await this.#finish();
	}

	/** Hands one event of the binding to the streams; true when stdout is full. */
	#deliver(event: native.ChannelEvent): boolean {
		// Output of a channel destroyed here, or that overflowed, is dropped: nobody waits for it any more.
		const dropped = this.destroyed || this.endReason === 'overflow';
		const full = event.data !== undefined && !this.#eof && !dropped && !this.push(event.data);

		// Error output does not hold stdout: a reader of stdout alone still gets it. What waits unread in
		// `stderr` is held to the binding's limit instead.
		if (event.stderr && !dropped && !this.#eof) {
			this.stderr.push(event.stderr);

			if (this.stderr.readableLength > this.#channel.maxUnreadBytes) {
				this.#overflow();
			}
		}

		// The Server's EOF ends both outputs: SSH sends no error output after it either.
		if (event.eof && !this.#eof) {
			this.#eof = true;

			if (!this.destroyed) {
				this.push(null);
				this.#endStderr();
			}
		}

		// A channel destroyed here reports no exit: its result is unknown to whoever destroyed it.
		if (dropped) {
			return full;
		}

		if (event.exitCode !== undefined) {
			this.#exitCode = event.exitCode;
			this.emit('exit', event.exitCode);
		}

		if (event.exitSignal !== undefined) {
			this.#exitSignal = `SIG${event.exitSignal}`;
			this.emit('exit', null, this.#exitSignal);
		}

		return full;
	}

	/** As ssh2: the readable ends ('end' once read), the writable ends, then 'close' with the exit code, once. */
	async #finish() {
		if (this.#finishing) {
			return;
		}

		this.#finishing = true;

		// Only SSH EOF completes a socket read. Commands have an independent exit status.
		if (!this.#eof && !this.destroyed) {
			if (!this.#socketSession) {
				this.push(null);
			} else if (this.endReason === 'overflow') {
				this.destroy(new SshError('CHANNEL_OVERFLOW', 'Unread socket data exceeded maxUnreadBytes'));
			} else if (this.endReason === 'session') {
				// Session.closed supplies the remote error, or null for a local shutdown.
				const error = await this.#socketSession;
				this.destroy(error ?? undefined);
			} else {
				this.destroy(new SshError('CHANNEL_FAILED', 'The server closed the forwarded socket before EOF'));
			}
		}

		// An overflow dropped output, and a destroy stopped listening: the result is unknown, whatever came before.
		const unknown = this.destroyed || this.endReason === 'overflow';
		this.#endStderr();

		const emitClose = () => {
			this.#closeEmitted = true;

			// Mark a completed Duplex closed for finished() callers arriving after our custom 'close'.
			if (this.readableEnded) {
				this.destroy();
			}

			this.emit('close', unknown ? null : this.#exitCode, unknown ? null : this.#exitSignal);
		};

		const close = () => {
			if (this.destroyed || this.writableFinished) {
				emitClose();
			} else {
				this.end(emitClose);
			}
		};

		// As ssh2, 'close' follows 'end', even for a reader that resumes late: its output waits in the readable.
		// A destroyed stream never emits 'end', and an overflowed one dropped its output: neither waits.
		if (this.destroyed || this.readableEnded || this.endReason === 'overflow') {
			setImmediate(close);

			return;
		}

		let done = false;

		const once = () => {
			if (!done) {
				done = true;
				setImmediate(close);
			}
		};

		this.once('end', once);
		// The reader may destroy the stream before it reads the end.
		this.#destroyedWhileEnding = once;

		// Nothing waits to be read, as for a command without output: 'end' needs no reader, so `exit` settles.
		if (this.readableLength === 0) {
			this.read(0);
		}
	}

	#endStderr() {
		if (!this.stderr.destroyed) {
			this.stderr.push(null);
		}
	}

	override _read() {
		void this.#pump();
	}

	/** Closes the channel as the binding does past its limit: the output is dropped and the result unknown. */
	#overflow() {
		this.#overflowed = true;
		this.endReason = 'overflow';
		this.#channel.close().catch(() => {});
	}

	/** As ssh2: a write after the channel closed is dropped without an error, also once its writable ended. */
	// oxlint-disable-next-line anti-slop/no-unknown-parameters -- Node's signature of `write()`.
	override write(chunk: unknown, encoding?: BufferEncoding | WriteCallback, callback?: WriteCallback): boolean {
		// oxlint-disable-next-line anti-slop/no-runtime-typeof -- tells Node's overloads of `write()` apart.
		const done = typeof encoding === 'function' ? encoding : callback;

		if (this.#closeEmitted || this.writableEnded || this.destroyed) {
			if (done) {
				process.nextTick(done);
			}

			return false;
		}

		// oxlint-disable-next-line anti-slop/no-runtime-typeof -- tells Node's overloads of `write()` apart.
		return typeof encoding === 'string' ? super.write(chunk, encoding, done) : super.write(chunk, done);
	}

	// A write on a channel that closed, or on a lost connection, is dropped without an error: the channel's 'close'
	// already tells the reader, and a command that exits before reading all its input is not a failure.
	override _write(chunk: Buffer, _encoding: BufferEncoding, callback: WriteCallback) {
		this.#channel.write(chunk).then(
			() => callback(),
			() => callback(),
		);
	}

	override _final(callback: WriteCallback) {
		this.#channel.eof().then(
			() => callback(),
			() => callback(),
		);
	}

	// The binding ends the channel; `ended()` then drives the one 'close'.
	override _destroy(error: Error | null, callback: WriteCallback) {
		if (!this.#closeEmitted) {
			this.#destroyedWhileEnding?.();
			this.stderr.destroy();
			this.#channel.close().catch(() => {});
		}

		callback(error);
	}

	/** Resizes the pseudo-terminal. */
	resize(size: { rows: number; cols: number }) {
		this.#channel.resize(size.cols, size.rows).catch(() => {});
	}

	/** ssh2's order: rows, then columns. */
	setWindow(rows: number, cols: number) {
		this.resize({ rows, cols });
	}

	/** `await using`: destroys the channel unless it already closed, and waits for its 'close'. */
	async [Symbol.asyncDispose]() {
		if (!this.#closeEmitted) {
			this.destroy();
		}

		await this.exit;
	}
}

function endReasonOf(reason: string): EndReason {
	return reason === 'closed' || reason === 'destroyed' || reason === 'overflow' ? reason : 'session';
}
