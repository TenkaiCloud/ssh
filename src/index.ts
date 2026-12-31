import { isIP, type Socket } from 'node:net';
import { Readable } from 'node:stream';
import {
	aborted,
	Channel,
	hostKeyAlgorithmOf,
	hostVerifierOf,
	LoopHold,
	native,
	privateKeyOf,
	socketOf,
	SshError,
	typed,
	type EndReason,
	type Exit,
	type HostKeyAlgorithm,
	type HostVerifier,
	type HostVerifierFailure,
	type SshErrorCode,
} from './internal.js';
// @tenkaicloud/ssh: an SSH client for Node.js with hybrid post-quantum key exchange, over russh.
//
//   await using session = await connect({ host, username, privateKey, hostKeyFingerprint })
//   const { stdout, exitCode } = await session.exec('uptime')
//   await using logs = await session.spawn('docker logs -f app')
//   const docker = await session.openUnixSocket('/var/run/docker.sock')
//
// `@tenkaicloud/ssh/ssh2` offers the same client shaped like ssh2's `Client`.

export { Channel, SshError };

export type { EndReason, Exit, HostKeyAlgorithm, HostVerifier, SshErrorCode };

export type KeyPair = native.KeyPair;

export type Ed25519KeyPair = KeyPair;

export type EcdsaP384KeyPair = KeyPair;

/** Synchronously generates an OpenSSH Ed25519 public line and its unencrypted private key in memory. */
export function generateEd25519KeyPair(): Ed25519KeyPair {
	try {
		return native.generateEd25519KeyPair();
	} catch (error) {
		throw typed(error);
	}
}

/** Synchronously generates an OpenSSH ECDSA P-384 public line and its unencrypted private key in memory. */
export function generateEcdsaP384KeyPair(): EcdsaP384KeyPair {
	try {
		return native.generateEcdsaP384KeyPair();
	} catch (error) {
		throw typed(error);
	}
}

export interface ConnectOptions {
	/** A host name or an address. The client connects to it when `sock` is not given. */
	host?: string;
	/** Default 22. */
	port?: number;
	/**
	 * A TCP socket of Node, connecting or connected, that nothing has read from yet. The client takes it over: its
	 * descriptor is duplicated and the Node socket destroyed, also when `connect` fails. Use it to choose the address
	 * yourself. Node reads a socket once it connects: pause it before then if you wait for its 'connect'.
	 */
	sock?: Socket;
	username: string;
	/** An unencrypted OpenSSH Ed25519 or ECDSA P-384 private key. Any other key throws `INVALID_KEY` before any connection. */
	privateKey: string | Uint8Array;
	/**
	 * The server host key algorithm to negotiate. Defaults to `'ssh-ed25519'`.
	 * Choose `'ecdsa-sha2-nistp384'` or `'rsa-sha2-512'` when pinning a P-384 or RSA host key.
	 */
	hostKeyAlgorithm?: HostKeyAlgorithm;
	/** `SHA256:…`, as `ssh-keygen -lf` prints it. Used when no `hostVerifier` is given. */
	hostKeyFingerprint?: string;
	/**
	 * Called with the Server's negotiated host key in SSH wire format, at the first key exchange only. Return `true`,
	 * synchronously, to trust it; any other answer, or a throw, refuses the Server with `HOST_KEY_REJECTED`.
	 */
	hostVerifier?: HostVerifier;
	/** From `connect()` to the end of authentication, in ms. Default 20000; 0 waits without limit. */
	readyTimeout?: number;
	/** In ms. Default 10000; 0 disables keepalives and the inactivity timeout. */
	keepaliveInterval?: number;
	/** Unanswered keepalives before the session ends. Default 3. */
	keepaliveCountMax?: number;
	/** Unread output a channel may hold on stdout, and on stderr, before it closes. Default 64 MiB each. */
	maxUnreadBytes?: number;
	/** Aborts the connection while it is being established. */
	signal?: AbortSignal;
}

export interface SpawnOptions {
	/** Runs the command on a pseudo-terminal (`xterm-256color`). */
	pty?: { rows: number; cols: number };
	/** Aborts the open, then destroys the channel. */
	signal?: AbortSignal;
}

export interface TcpSocketOptions {
	/** Originator address reported to the SSH server. Default `127.0.0.1`. */
	sourceAddress?: string;
	/** Originator port reported to the SSH server. Default 0. */
	sourcePort?: number;
	/** Aborts the open, then destroys the channel. */
	signal?: AbortSignal;
}

export interface ExecOptions extends SpawnOptions {
	/** What the command reads on stdin. Once started, the command owns the stream and destroys it on exit. */
	input?: string | Uint8Array | Readable;
	/** Output kept of stdout and of stderr each; the rest is read and dropped, and `truncated` is set. */
	maxOutputBytes?: number;
}

export interface ExecResult extends Exit {
	stdout: string;
	stderr: string;
	/** Whether `maxOutputBytes` dropped output. */
	truncated: boolean;
}

/**
 * Connects and authenticates. Rejects with an `SshError`; a key it cannot use rejects before any connection.
 * The session holds Node's event loop until it closes, as a socket does: close or destroy it.
 */
export async function connect(options: ConnectOptions): Promise<Session> {
	const readyTimeout = options.readyTimeout ?? 20_000;
	const started = Date.now();
	const verifierFailure: HostVerifierFailure = {};
	const verifier = options.hostVerifier ? hostVerifierOf(options.hostVerifier, verifierFailure) : undefined;
	const hold = new LoopHold();

	try {
		const privateKey = privateKeyOf(options.privateKey);
		const hostKeyAlgorithm = hostKeyAlgorithmOf(options.hostKeyAlgorithm);

		const session = await cancellable(options.signal, async (cancel) => {
			const socket = options.sock ? await socketOf(options.sock, readyTimeout, options.signal) : undefined;

			const settings = {
				host: options.host,
				port: options.port ?? 22,
				username: options.username,
				privateKey,
				hostKeyAlgorithm,
				hostKeyFingerprint: options.hostKeyFingerprint,
				keepaliveIntervalMs: options.keepaliveInterval,
				keepaliveCountMax: options.keepaliveCountMax,
				maxUnreadBytes: options.maxUnreadBytes,
				readyTimeoutMs: readyTimeout === 0 ? 0 : Math.max(1, readyTimeout - (Date.now() - started)),
			};

			return native.connect(settings, socket, verifier, cancel);
		});

		// The handshake ended, but its answer waited for the event loop while the signal aborted.
		if (options.signal?.aborted) {
			session.destroy();

			throw aborted();
		}

		return new Session(session, hold);
	} catch (error) {
		hold.release();
		// The client took `sock` over, also when it fails before handing it to the binding.
		options.sock?.destroy();

		if (verifierFailure.error !== undefined && error instanceof Error) {
			error.cause = verifierFailure.error;
		}

		throw error;
	}
}

/** Runs `run` with a native cancellation that `signal` cancels, and moves native errors to `SshError`. */
async function cancellable<T>(signal: AbortSignal | undefined, run: (cancel: native.Cancellation) => Promise<T>) {
	if (signal?.aborted) {
		throw aborted();
	}

	const cancel = new native.Cancellation();
	const onAbort = () => cancel.cancel();
	signal?.addEventListener('abort', onAbort, { once: true });

	try {
		return await run(cancel);
	} catch (error) {
		throw typed(error);
	} finally {
		signal?.removeEventListener('abort', onAbort);
	}
}

/** An authenticated SSH session. Create it with `connect()`. */
export class Session {
	/** Resolves once the session ended: null when it was closed or destroyed here, or why it ended. Never rejects. */
	readonly closed: Promise<SshError | null>;
	#session: native.SshSession;

	/** @internal */
	constructor(session: native.SshSession, hold: LoopHold) {
		this.#session = session;
		this.closed = session.closed().then((reason) => {
			hold.release();

			return reason ? new SshError('CONNECTION_LOST', reason) : null;
		});
	}

	/** The key exchange of the session, such as `mlkem768x25519-sha256`. */
	get kex(): string {
		return this.#session.kex;
	}

	/**
	 * Runs `command` to its end and resolves with its output and exit. A command that fails resolves too, with its
	 * exit code; `exitCode` is null when the result is unknown, such as when the session dropped. Rejects with an
	 * `SshError` when the command cannot start, or `ABORTED` when `signal` aborts.
	 */
	async exec(command: string, options: ExecOptions = {}): Promise<ExecResult> {
		const { input, maxOutputBytes, signal } = options;
		const channel = await this.spawn(command, options);
		const stdout = new Output(maxOutputBytes);
		const stderr = new Output(maxOutputBytes);
		channel.on('data', (chunk: Buffer) => stdout.append(chunk));
		channel.stderr.on('data', (chunk: Buffer) => stderr.append(chunk));
		let inputError: unknown;

		const onInputError = (error: Error) => {
			inputError = error;
			channel.destroy();
		};

		if (input === undefined) {
			channel.end();
		} else if (!(input instanceof Readable)) {
			channel.end(input);
		} else {
			input.once('error', onInputError);
			input.pipe(channel);
		}

		const exit = await channel.exit;

		if (input instanceof Readable) {
			input.off('error', onInputError);
			input.destroy();
		}

		if (signal?.aborted) {
			throw aborted();
		}

		if (inputError !== undefined) {
			throw inputError;
		}

		return { ...exit, stdout: stdout.text(), stderr: stderr.text(), truncated: stdout.truncated || stderr.truncated };
	}

	/** Starts `command` and hands its channel over. Destroy the channel, or let the command end, to close it. */
	async spawn(command: string, options: SpawnOptions = {}): Promise<Channel> {
		const pty = options.pty ? { columns: options.pty.cols, rows: options.pty.rows } : undefined;

		return this.#channel((cancel) => this.#session.openExec(command, pty, cancel), options.signal);
	}

	/** Opens a stream to a Unix socket of the Server, such as `/var/run/docker.sock`. */
	async openUnixSocket(path: string, options: { signal?: AbortSignal } = {}): Promise<Channel> {
		return this.#channel((cancel) => this.#session.openStreamLocal(path, cancel), options.signal, this.closed);
	}

	/** Opens a TCP stream to `host:port` from the SSH server (`direct-tcpip`). */
	async openTcpSocket(host: string, port: number, options: TcpSocketOptions = {}): Promise<Channel> {
		const { sourceAddress = '127.0.0.1', sourcePort = 0, signal } = options;

		// oxlint-disable-next-line anti-slop/no-runtime-typeof -- validate JavaScript calls before N-API conversion.
		if (typeof host !== 'string' || !host.trim() || host.includes('\0')) {
			throw new SshError('INVALID_ARGUMENT', 'The destination host must be a non-empty name or IP address');
		}

		if (!isIP(sourceAddress)) {
			throw new SshError('INVALID_ARGUMENT', 'The source address must be an IP address');
		}

		// N-API converts numbers to unsigned integers, so 22.5 would silently connect to port 22.
		if (!Number.isInteger(port) || port < 1 || port > 65535) {
			throw new SshError('INVALID_ARGUMENT', 'The destination port must be an integer from 1 to 65535');
		}

		if (!Number.isInteger(sourcePort) || sourcePort < 0 || sourcePort > 65535) {
			throw new SshError('INVALID_ARGUMENT', 'The source port must be an integer from 0 to 65535');
		}

		return this.#channel(
			(cancel) => this.#session.openDirectTcpip(host, port, sourceAddress, sourcePort, cancel),
			signal,
			this.closed,
		);
	}

	async #channel(
		open: (cancel: native.Cancellation) => Promise<native.SshChannel>,
		signal?: AbortSignal,
		socketSession?: Promise<SshError | null>,
	) {
		const opened = await cancellable(signal, open);
		const channel = new Channel(opened, socketSession);

		// The open answered, but its answer waited for the event loop while the signal aborted.
		if (signal?.aborted) {
			channel.destroy();

			throw aborted();
		}

		if (signal) {
			const onAbort = () => channel.destroy();
			signal.addEventListener('abort', onAbort, { once: true });
			void channel.exit.then(() => signal.removeEventListener('abort', onAbort));
		}

		return channel;
	}

	/** Disconnects politely, then cuts the connection after 2 s; resolves once the session ended. */
	async close(): Promise<void> {
		await this.#session.close();
		await this.closed;
	}

	/** Cuts the connection at once. */
	destroy() {
		this.#session.destroy();
	}

	/** `await using`: closes the session. */
	async [Symbol.asyncDispose]() {
		await this.close();
	}
}

/** What `exec` keeps of one stream: up to `maximum` bytes. */
class Output {
	truncated = false;
	#chunks: Buffer[] = [];
	#size = 0;
	#maximum: number;

	constructor(maximum = Number.POSITIVE_INFINITY) {
		this.#maximum = maximum;
	}

	append(chunk: Buffer) {
		const room = this.#maximum - this.#size;

		if (chunk.length > room) {
			this.truncated = true;
		}

		if (room > 0) {
			const kept = chunk.length > room ? chunk.subarray(0, room) : chunk;
			this.#chunks.push(kept);
			this.#size += kept.length;
		}
	}

	text() {
		return Buffer.concat(this.#chunks).toString('utf8');
	}
}
