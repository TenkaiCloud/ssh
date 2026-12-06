// @tenkaicloud/ssh/ssh2: the client of @tenkaicloud/ssh shaped like ssh2's `Client`, so it replaces ssh2 without changing
// its callers. New code should use the promise API of `@tenkaicloud/ssh`.
//
// What it keeps from ssh2:
// - 'ready', then 'error' and 'close' when the session ends badly; only 'close' after `destroy()` or `end()`;
// - a key it cannot use throws from `connect()`, before any connection;
// - `exec(command, [options], callback)` and `openssh_forwardOutStreamLocal(path, callback)`, with channels that
//   emit 'data', `stderr` 'data', 'exit', and 'close' with the exit code and signal;
// - `level: 'client-authentication'` and `'client-timeout'` on errors, and ssh2's messages for a host key and a
//   timeout.
// What differs is in the README: the narrow scope, the required host verification and the close on overflow.
import { EventEmitter } from 'node:events';
import { Channel, privateKeyOf, SshError } from './internal.js';
import { connect, type ConnectOptions, type Session } from './index.js';

export { Channel, SshError };

export type ConnectConfig = Omit<ConnectOptions, 'signal'>;

/**
 * Typed as `@types/ssh2` types it, so ssh2's callers compile unchanged: when `error` is set, the channel did not open
 * and `channel` is undefined.
 */
export type ChannelCallback = (error: Error | undefined, channel: Channel) => void;

export interface ExecOptions {
	/** Runs the command on a pseudo-terminal (`xterm-256color`), 24 rows of 80 columns unless given. */
	pty?: { rows?: number; cols?: number };
}

/** An SSH client, shaped like ssh2's `Client`. */
export class Client extends EventEmitter {
	#session: Session | null = null;
	#abort: AbortController | null = null;
	#closed = false;

	/** The key exchange of the session, such as `mlkem768x25519-sha256`; null before 'ready'. */
	get kex(): string | null {
		return this.#session?.kex ?? null;
	}

	/** Throws `INVALID_KEY` at once for a key it cannot use; every other failure comes as 'error', then 'close'. */
	connect(config: ConnectConfig): void {
		try {
			privateKeyOf(config.privateKey);
		} catch (error) {
			// The client took `sock` over, also when the key stops it at once.
			config.sock?.destroy();

			throw error;
		}

		// A client connects again after it closed, as ssh2's does.
		this.#session = null;
		this.#closed = false;
		const abort = new AbortController();
		this.#abort = abort;
		// Events leave the promise chain, so a listener that throws is an uncaught exception, as with ssh2.
		connect({ ...config, signal: abort.signal }).then(
			(session) => {
				if (this.#closed || abort.signal.aborted) {
					session.destroy();

					return;
				}

				this.#session = session;
				void session.closed.then((error) =>
					setImmediate(() => {
						if (error) {
							this.emit('error', error);
						}

						this.#emitClose();
					}),
				);
				// `destroy()` or `end()` may come before 'ready' does: then the client only closes.
				setImmediate(() => {
					if (!this.#closed && !abort.signal.aborted) {
						this.emit('ready');
					}
				});
			},
			(error: Error) =>
				setImmediate(() => {
					if (!this.#closed) {
						this.emit('error', error);
						this.#emitClose();
					}
				}),
		);
	}

	exec(command: string, callback: ChannelCallback): void;
	exec(command: string, options: ExecOptions, callback: ChannelCallback): void;
	exec(command: string, optionsOrCallback: ExecOptions | ChannelCallback, maybeCallback?: ChannelCallback): void {
		const [options, callback] =
			// oxlint-disable-next-line anti-slop/no-runtime-typeof -- tells ssh2's overloads of `exec()` apart.
			typeof optionsOrCallback === 'function' ? [{}, optionsOrCallback] : [optionsOrCallback, maybeCallback];

		const pty = options.pty ? { rows: options.pty.rows ?? 24, cols: options.pty.cols ?? 80 } : undefined;
		this.#open((session) => session.spawn(command, { pty }), callback);
	}

	/** Opens a stream to a Unix socket of the Server, such as `/var/run/docker.sock`. */
	openssh_forwardOutStreamLocal(socketPath: string, callback: ChannelCallback): void {
		this.#open((session) => session.openUnixSocket(socketPath), callback);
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

			return;
		}

		open(session).then(
			(channel) => setImmediate(callback, undefined, channel),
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
	}

	/** Disconnects politely, then cuts the connection after 2 s. */
	end(): void {
		this.#abort?.abort();

		if (this.#session) {
			void this.#session.close();
		} else {
			this.destroy();
		}
	}

	/** Cuts the connection at once. */
	destroy(): void {
		this.#abort?.abort();
		this.#session?.destroy();

		if (!this.#session) {
			this.#emitClose();
		}
	}

	#emitClose() {
		if (!this.#closed) {
			this.#closed = true;
			this.emit('close');
		}
	}
}
