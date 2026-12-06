import { EventEmitter } from 'node:events';
import type { Socket } from 'node:net';
import { Duplex, PassThrough } from 'node:stream';

export type SshErrorCode =
	| 'CONNECT_FAILED'
	| 'HANDSHAKE_TIMEOUT'
	| 'HOST_KEY_REJECTED'
	| 'CLIENT_AUTHENTICATION'
	| 'WEAK_KEX'
	| 'INVALID_KEY'
	| 'ABORTED'
	| 'CHANNEL_FAILED'
	| 'CONNECTION_LOST'
	| 'NOT_CONNECTED';

/** Every failure of this package. */
export declare class SshError extends Error {
	readonly code: SshErrorCode;
	/** As ssh2: `client-authentication` for a refused key, `client-timeout` for a handshake timeout. */
	level?: 'client-authentication' | 'client-timeout';
}

export interface ConnectConfig {
	/** A host name or an address. The package connects to it when `sock` is not given. */
	host?: string;
	/** Default 22. */
	port?: number;
	/**
	 * A TCP socket of Node, connecting or connected, that nothing has read from yet. The client takes it over: its
	 * descriptor is duplicated and the Node socket destroyed. Use it to choose the address yourself.
	 */
	sock?: Socket;
	username: string;
	/** An unencrypted OpenSSH Ed25519 private key. Any other key throws `INVALID_KEY` from `connect()`. */
	privateKey: string | Buffer | Uint8Array;
	/** `SHA256:…`, as `ssh-keygen -lf` prints it. Used when no `hostVerifier` is given. */
	hostKeyFingerprint?: string;
	/**
	 * Called with the Server's Ed25519 host key in SSH wire format, during the first key exchange only. Return
	 * `true`, synchronously, to trust it; any other answer, or a throw, refuses the Server.
	 */
	hostVerifier?: (key: Buffer) => boolean;
	/** From `connect()` to the end of authentication, in ms. Default 20000; 0 waits without limit. */
	readyTimeout?: number;
	/** In ms. Default 10000; 0 disables keepalives and the inactivity timeout. */
	keepaliveInterval?: number;
	/** Unanswered keepalives before the session ends. Default 3. */
	keepaliveCountMax?: number;
	/** Unread output a channel may hold before it is closed with `close(null)`. Default 64 MiB. */
	maxUnreadBytes?: number;
}

export interface ExecOptions {
	/** Runs the command on a pseudo-terminal (`xterm-256color`). */
	pty?: { rows?: number; cols?: number };
}

/**
 * A channel: stdout is the readable side, stdin the writable side, stderr a stream of its own. 'close' comes once,
 * after 'end', with the exit code, or null when the result is unknown: the session dropped, the channel was
 * destroyed, or its unread output passed `maxUnreadBytes`.
 */
export declare class Channel extends Duplex {
	readonly stderr: PassThrough;
	/** Why the channel ended, once it did. */
	endReason: 'closed' | 'destroyed' | 'overflow' | 'session' | null;
	/** Resizes the pseudo-terminal, in ssh2's order. */
	setWindow(rows: number, cols: number, height?: number, width?: number): void;

	on(event: 'exit', listener: (code: number | null, signal?: string) => void): this;
	on(event: 'close', listener: (code: number | null, signal?: string | null) => void): this;
	on(event: string | symbol, listener: (...args: any[]) => void): this;
	once(event: 'exit', listener: (code: number | null, signal?: string) => void): this;
	once(event: 'close', listener: (code: number | null, signal?: string | null) => void): this;
	once(event: string | symbol, listener: (...args: any[]) => void): this;
}

export type ChannelCallback = (error: SshError | undefined, channel: Channel) => void;

/** An SSH client, shaped like ssh2's `Client`. */
export declare class Client extends EventEmitter {
	/** The key exchange of the session, such as `mlkem768x25519-sha256`; null before 'ready'. */
	readonly kex: string | null;
	/** Throws `INVALID_KEY` at once for a key it cannot use; every other failure comes as 'error', then 'close'. */
	connect(config: ConnectConfig): void;
	exec(command: string, callback: ChannelCallback): void;
	exec(command: string, options: ExecOptions, callback: ChannelCallback): void;
	/** Opens a stream to a Unix socket of the Server, such as `/var/run/docker.sock`. */
	openssh_forwardOutStreamLocal(socketPath: string, callback: ChannelCallback): void;
	/** Disconnects politely, then cuts the connection after 2 s. */
	end(): void;
	/** Cuts the connection at once. */
	destroy(): void;

	on(event: 'ready' | 'close', listener: () => void): this;
	on(event: 'error', listener: (error: SshError) => void): this;
	once(event: 'ready' | 'close', listener: () => void): this;
	once(event: 'error', listener: (error: SshError) => void): this;
}
