// @tenkaicloud/ssh/ssh2: a subset of ssh2's `Client`. New code should use the promise API of `@tenkaicloud/ssh`.
//
// What it keeps from ssh2:
// - 'ready', then 'error' and 'close' when the session ends badly; only 'close' after `destroy()` or `end()`;
// - a key it cannot use throws from `connect()`, before any connection;
// - `exec`, `forwardOut` and `openssh_forwardOutStreamLocal`, with channels that
//   emit 'data', `stderr` 'data', 'exit', and 'close' with the exit code and signal;
// - `level: 'client-authentication'` and `'client-timeout'` on errors, and ssh2's messages for a host key and a
//   timeout.
// What differs is in the README: the narrow scope, the required host verification and the close on overflow.
import { EventEmitter } from 'node:events';
import { Channel, hostKeyAlgorithmOf, privateKeyOf, SshError, type HostKeyAlgorithm } from './internal.js';
import { connect, type ConnectOptions, type Session } from './index.js';

export { Channel, SshError };

export type { HostKeyAlgorithm };

export type ConnectConfig = Omit<ConnectOptions, 'signal'>;

/** As in ssh2, check `error` first: if it is set, the channel did not open and is undefined. */
export type ChannelCallback = (error: Error | undefined, channel: Channel) => void;

export interface ExecOptions {
	/** Runs the command on a pseudo-terminal (`xterm-256color`), 24 rows of 80 columns unless given. */
	pty?: { rows?: number; cols?: number };
}

/** An SSH client, shaped like ssh2's `Client`. */
export class Client extends EventEmitter {
	#session: Session | null = null;
	#abort: AbortController | null = null;

	/** The key exchange of the session, such as `mlkem768x25519-sha256`; null before 'ready'. */
	get kex(): string | null {
		return this.#session?.kex ?? null;
	}

	/**
	 * Throws `INVALID_KEY` or `INVALID_ARGUMENT` at once for an unusable key or host key algorithm;
	 * every other failure comes as 'error', then 'close'.
	 */
	connect(config: ConnectConfig): this {
		try {
			privateKeyOf(config.privateKey);
			hostKeyAlgorithmOf(config.hostKeyAlgorithm);
		} catch (error) {
			// The client took `sock` over, also when validation stops it at once.
			config.sock?.destroy();

			throw error;
		}

		// Only this attempt may emit events, even if a previous session is still closing.
		if (this.#abort && !this.#abort.signal.aborted) {
			this.#abort.abort();
			this.#session?.destroy();
		}

		this.#session = null;
		const abort = new AbortController();
		this.#abort = abort;
		// Events leave the promise chain, so a listener that throws is an uncaught exception, as with ssh2.
		connect({ ...config, signal: abort.signal }).then(
			(session) => {
				if (abort.signal.aborted) {
					session.destroy();

					return;
				}

				this.#session = session;
				void session.closed.then((error) => setImmediate(() => this.#close(abort, error)));
				// `destroy()` or `end()` may come before 'ready' does: then the client only closes.
				setImmediate(() => {
					if (this.#abort === abort && !abort.signal.aborted) {
						this.emit('ready');
					}
				});
			},
			(error: Error) => setImmediate(() => this.#close(abort, error)),
		);

		return this;
	}

	exec(command: string, callback: ChannelCallback): this;
	exec(command: string, options: ExecOptions, callback: ChannelCallback): this;
	exec(command: string, optionsOrCallback: ExecOptions | ChannelCallback, maybeCallback?: ChannelCallback): this {
		const [options, callback] =
			// oxlint-disable-next-line anti-slop/no-runtime-typeof -- tells ssh2's overloads of `exec()` apart.
			typeof optionsOrCallback === 'function' ? [{}, optionsOrCallback] : [optionsOrCallback, maybeCallback];

		const pty = options.pty ? { rows: options.pty.rows ?? 24, cols: options.pty.cols ?? 80 } : undefined;

		return this.#open((session) => session.spawn(command, { pty }), callback);
	}

	/** Opens a TCP stream from the SSH server. The source identifies the originator to the server. */
	// oxlint-disable-next-line boringnode/max-params -- ssh2's forwardOut takes five positional arguments.
	forwardOut(sourceAddress: string, sourcePort: number, host: string, port: number, callback: ChannelCallback): this {
		return this.#open((session) => session.openTcpSocket(host, port, { sourceAddress, sourcePort }), callback);
	}

	/** Opens a stream to a Unix socket of the Server, such as `/var/run/docker.sock`. */
	openssh_forwardOutStreamLocal(socketPath: string, callback: ChannelCallback): this {
		return this.#open((session) => session.openUnixSocket(socketPath), callback);
	}

	#open(open: (session: Session) => Promise<Channel>, callback?: ChannelCallback) {
		if (!callback) {
			throw new TypeError('A callback is required');
		}

		// SAFETY: as ssh2, a channel that did not open calls back with its error alone; `ChannelCallback` says so.
		const fail = callback as (error: Error) => void;
		const session = this.#session;

		if (!session) {
			process.nextTick(fail, new SshError('NOT_CONNECTED', 'Not connected'));

			return this;
		}

		open(session).then(
			// Let callers attach error handlers before the first native read completes.
			(channel) => process.nextTick(callback, undefined, channel),
			async (error: Error) => {
				// As ssh2: the connection reports its end before a channel the end refused.
				if (error instanceof SshError && error.code === 'CONNECTION_LOST') {
					let timer: NodeJS.Timeout | undefined;
					await Promise.race([session.closed, new Promise((resolve) => (timer = setTimeout(resolve, 1000)))]);
					clearTimeout(timer);
				}

				setImmediate(fail, error);
			},
		);

		return this;
	}

	/** Disconnects politely, then cuts the connection after 2 s. */
	end(): this {
		this.#abort?.abort();

		if (this.#session) {
			void this.#session.close();
		} else {
			this.destroy();
		}

		return this;
	}

	/** Cuts the connection at once. */
	destroy(): this {
		this.#abort?.abort();
		this.#session?.destroy();

		if (!this.#session && this.#abort) {
			this.#close(this.#abort, null);
		}

		return this;
	}

	#close(abort: AbortController, error: Error | null) {
		if (this.#abort === abort && error && !abort.signal.aborted) {
			this.emit('error', error);
		}

		// An error listener can reconnect synchronously.
		if (this.#abort === abort) {
			this.#abort = null;
			this.#session = null;
			this.emit('close');
		}
	}
}
