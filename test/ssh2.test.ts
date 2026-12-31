// The ssh2-shaped client, run against the Server of `test/start-sshd.sh`.
import assert from 'node:assert/strict';
import { once } from 'node:events';
import http from 'node:http';
import https from 'node:https';
import net, { type AddressInfo } from 'node:net';
import { text } from 'node:stream/consumers';
import { test, type TestContext } from 'node:test';
import tls from 'node:tls';
import { Client, SshError, type Channel, type ConnectConfig, type HostKeyAlgorithm } from '../src/ssh2.js';
import {
	base,
	corruptEcdsaP384Scalar,
	fingerprintOf,
	hostKeyFingerprints,
	hostKeyTypeOf,
	key,
	nonOpenSshPrivateKeys,
	port,
	sleep,
} from './server.js';

/** A connected client, destroyed after the test. */
async function connected(t: TestContext, config: Partial<ConnectConfig> = {}) {
	const client = new Client();
	await new Promise<void>((resolve, reject) => {
		client.once('ready', resolve).once('error', reject);
		client.connect({ ...base, ...config });
	});
	t.after(() => client.destroy());

	return client;
}

/** The error a connection ends with. */
function connectError(config: Partial<ConnectConfig>) {
	return new Promise<SshError & { cause?: Error }>((resolve, reject) => {
		const client = new Client();
		client.once('ready', () => (client.destroy(), reject(new Error('it connected'))));
		client.once('error', resolve);
		client.connect({ ...base, ...config });
	});
}

const exec = (client: Client, command: string, options = {}) =>
	new Promise<Channel>((resolve, reject) =>
		client.exec(command, options, (error, channel) => (error ? reject(error) : resolve(channel))),
	);

/** Everything a command writes, with how it ended. */
function collect(
	channel: Channel,
): Promise<{ stdout: string; stderr: string; code: number | null; signal: string | null }> {
	let stdout = '';
	let stderr = '';
	channel.on('data', (data) => (stdout += data));
	channel.stderr.on('data', (data) => (stderr += data));

	return new Promise((resolve) =>
		channel.once('close', (code: number | null, signal: string | null) => resolve({ stdout, stderr, code, signal })),
	);
}

test('negotiates a post-quantum key exchange', async (t) => {
	const client = await connected(t);
	assert.match(client.kex ?? '', /^(sntrup761x25519-sha512(@openssh\.com)?|mlkem768x25519-sha256)$/u);
});

test('a command gets its input and reports its output, error output and exit code', async (t) => {
	const client = await connected(t);
	const channel = await exec(client, 'cat; echo err >&2; exit 4');
	const result = collect(channel);
	channel.end('from stdin');
	const collected = await result;
	assert.deepEqual(collected, { stdout: 'from stdin', stderr: 'err\n', code: 4, signal: null });
});

test('a command killed by a signal closes with the signal ssh2 names', async (t) => {
	const client = await connected(t);
	const channel = await exec(client, 'kill -KILL $$');
	const result = await collect(channel);
	assert.deepEqual([result.code, result.signal], [null, 'SIGKILL']);
});

test('a command on a pseudo-terminal sees its size change', async (t) => {
	const client = await connected(t);

	const terminal = await exec(client, `sh -c 'stty size; read l; stty size'`, {
		pty: { rows: 24, cols: 80 },
	});

	let seen = '';
	terminal.on('data', (data) => {
		seen += data;

		if (/24 80/u.test(seen) && !seen.includes('x')) {
			terminal.setWindow(40, 120);
			setTimeout(() => terminal.write('x\r'), 200);
		}
	});
	const code = await new Promise((resolve) => terminal.once('close', resolve));
	assert.equal(code, 0);
	assert.match(seen, /40 120/u);
});

const unixSocket = (client: Client, path: string) =>
	new Promise<Channel>((resolve, reject) =>
		client.openssh_forwardOutStreamLocal(path, (error, channel) => (error ? reject(error) : resolve(channel))),
	);

const forward = (client: Client, port: number) =>
	new Promise<Channel>((resolve, reject) =>
		client.forwardOut('127.0.0.2', 0, '127.0.0.1', port, (error, channel) =>
			error ? reject(error) : resolve(channel),
		),
	);

test('a stream to a Unix socket of the Server carries data both ways', async (t) => {
	const client = await connected(t);
	const stream = await unixSocket(client, '/tmp/echo.sock');
	stream.write('ping');
	const [echo] = await Promise.all([new Promise((resolve) => stream.once('data', resolve))]);
	assert.equal(String(echo), 'ping');
	stream.destroy();
});

test('HTTP over a Unix socket rejects a truncated response without Content-Length', { timeout: 10000 }, async (t) => {
	const client = await connected(t, { maxUnreadBytes: 1 << 20 });
	const socket = await unixSocket(client, '/tmp/http.sock');

	const body = new Promise<void>((resolve, reject) => {
		http
			.get({ createConnection: () => socket }, (response) => {
				response.on('data', () => {
					response.pause();
					setTimeout(() => response.resume(), 20);
				});
				response.on('end', resolve).on('error', reject);
			})
			.on('error', reject);
	});

	await assert.rejects(body, { code: 'CHANNEL_OVERFLOW' });
});

test('client.end() closes forwardOut and Unix socket streams without an error or EOF', { timeout: 5000 }, async (t) => {
	const client = await connected(t);
	const tcp = await forward(client, 8080);
	const unix = await unixSocket(client, '/tmp/echo.sock');
	tcp.resume();
	unix.resume();
	client.end();
	await Promise.all([tcp.exit, unix.exit]);
	assert.equal(tcp.readableEnded, false);
	assert.equal(unix.readableEnded, false);
});

test('after a refused forwardOut, the same session carries verified HTTPS and exec', { timeout: 10000 }, async (t) => {
	const client = await connected(t);

	async function request(servername: string) {
		await using socket = await forward(client, 8443);

		const createConnection = () => tls.connect({ socket, servername, ca: key('server.crt') });

		return await new Promise<string>((resolve, reject) => {
			https
				.get(`https://${servername}:8443/health`, { createConnection }, (response) => {
					void text(response).then(resolve, reject);
				})
				.on('error', reject);
		});
	}

	await assert.rejects(forward(client, 8444), { name: 'SshError', code: 'CHANNEL_FAILED' });
	await assert.rejects(request('wrong.test'), { code: 'ERR_TLS_CERT_ALTNAME_INVALID' });
	const body = await request('service.test');
	assert.equal(body, 'healthy\n');
	const command = await exec(client, 'echo reused');
	const result = await collect(command);
	assert.equal(result.stdout, 'reused\n');
});

test('a socket of Node can be handed over', async (t) => {
	const sock = net.connect({ host: '127.0.0.1', port });
	const client = await connected(t, { host: undefined, sock });
	const channel = await exec(client, 'echo over sock');
	const result = await collect(channel);
	assert.equal(result.stdout, 'over sock\n');
});

test('a wrong host key refuses the Server', async () => {
	const error = await connectError({ hostKeyFingerprint: 'SHA256:wrong' });
	assert.equal(error.code, 'HOST_KEY_REJECTED');
});

test('only a synchronous true from hostVerifier trusts the Server', async (t) => {
	// oxlint-disable anti-slop/no-chained-type-assertions -- these verifiers break the contract on purpose.
	// SAFETY: these verifiers break the contract on purpose.
	const wrong = [
		async () => true,
		() => 1,
		() => {
			throw new Error('verifier threw');
		},
	] as unknown as Array<(key: Buffer) => boolean>;
	// oxlint-enable anti-slop/no-chained-type-assertions

	for (const hostVerifier of wrong) {
		const error = await connectError({ hostKeyFingerprint: undefined, hostVerifier });
		assert.equal(error.code, 'HOST_KEY_REJECTED');
	}

	const thrown = await connectError({
		hostKeyFingerprint: undefined,
		hostVerifier: () => {
			throw new Error('verifier threw');
		},
	});

	assert.ok(thrown.cause instanceof Error);
	assert.equal(thrown.cause.message, 'verifier threw');
	await connected(t, {
		hostKeyFingerprint: undefined,
		hostVerifier: (hostKey) => fingerprintOf(hostKey) === base.hostKeyFingerprint,
	});
});

test('a key it cannot use destroys the socket handed to connect()', () => {
	const sock = net.connect({ host: '127.0.0.1', port });
	assert.throws(() => new Client().connect({ ...base, sock, privateKey: 'not a key' }));
	assert.equal(sock.destroyed, true);
});

test('a key it cannot use throws from connect(), without the key in the message', () => {
	for (const privateKey of [
		key('rsa_key'),
		key('ecdsa_p256_key'),
		key('ecdsa_p521_key'),
		key('encrypted_ecdsa_p384_key'),
		...nonOpenSshPrivateKeys(),
		corruptEcdsaP384Scalar(key('client_ecdsa_p384_key')),
		'not a key',
		42,
	]) {
		assert.throws(
			// SAFETY: 42 is a key from JavaScript, which the types would refuse.
			() => new Client().connect({ ...base, privateKey: privateKey as string }),
			(error) => {
				assert.ok(error instanceof SshError);
				assert.equal(error.code, 'INVALID_KEY');
				assert.doesNotMatch(error.message, /PRIVATE KEY/u);

				return true;
			},
		);
	}
});

test('an unsupported hostKeyAlgorithm throws from connect() and destroys sock', () => {
	const sock = net.connect({ host: '127.0.0.1', port });
	assert.throws(
		() =>
			new Client().connect({
				...base,
				sock,
				// SAFETY: testing invalid runtime arguments from JavaScript callers.
				hostKeyAlgorithm: 'ssh-rsa' as HostKeyAlgorithm,
			}),
		{ name: 'SshError', code: 'INVALID_ARGUMENT' },
	);
	assert.equal(sock.destroyed, true);
});

test('a key as a Buffer connects', async (t) => {
	await connected(t, { privateKey: Buffer.from(base.privateKey) });
});

test('an ECDSA P-384 client key and selectable host key algorithms connect', async (t) => {
	for (const privateKey of [key('client_ecdsa_p384_key'), Buffer.from(key('client_ecdsa_p384_key'))]) {
		const client = await connected(t, {
			privateKey,
			hostKeyAlgorithm: 'ecdsa-sha2-nistp384',
			hostKeyFingerprint: hostKeyFingerprints['ecdsa-sha2-nistp384'],
		});

		const channel = await exec(client, 'echo ok');
		const result = await collect(channel);
		assert.equal(result.stdout, 'ok\n');
	}

	let seenWireType: string | undefined;
	await connected(t, {
		hostKeyAlgorithm: 'rsa-sha2-512',
		hostKeyFingerprint: undefined,
		hostVerifier: (hostKey) => {
			seenWireType = hostKeyTypeOf(hostKey);

			return fingerprintOf(hostKey) === hostKeyFingerprints['rsa-sha2-512'];
		},
	});
	assert.equal(seenWireType, 'ssh-rsa');
});

test('a refused user key reads as client-authentication', async () => {
	const error = await connectError({ privateKey: key('unknown_key') });
	assert.deepEqual([error.code, error.level], ['CLIENT_AUTHENTICATION', 'client-authentication']);
});

for (const stop of ['destroy', 'end'] as const) {
	test(`a client stopped by ${stop}() between its authentication and its ready only closes`, async () => {
		const client = new Client();
		const events: string[] = [];
		client.on('ready', () => events.push('ready'));
		client.on('error', () => events.push('error'));
		const closed = new Promise((resolve) => client.once('close', resolve));

		// Stops the client in the first check phase after the session exists, before the 'ready' it schedules.
		const poll = () => (client.kex === null ? setImmediate(poll) : client[stop]());

		client.connect(base);
		setImmediate(poll);
		await closed;
		await sleep(50);
		assert.deepEqual(events, []);
	});
}

test('reconnecting on close ignores the cancelled handshake', { timeout: 5000 }, async (t) => {
	const silent = net.createServer().listen(0, '127.0.0.1');
	t.after(() => silent.close());
	await once(silent, 'listening');
	const client = new Client();
	t.after(() => client.destroy());
	client.once('close', () => client.connect(base));
	const ready = once(client, 'ready');
	// SAFETY: the silent server listens on a TCP port.
	client.connect({ ...base, port: (silent.address() as AddressInfo).port });
	await once(silent, 'connection');
	client.destroy();
	await ready;
	const command = await exec(client, 'echo reconnected');
	const result = await collect(command);
	assert.equal(result.stdout, 'reconnected\n');
});

test('reconnecting immediately after end ignores the old session close', { timeout: 5000 }, async (t) => {
	const client = await connected(t);
	const ready = once(client, 'ready');
	client.end().connect(base);
	await ready;
	const command = await exec(client, 'echo reconnected');
	const result = await collect(command);
	assert.equal(result.stdout, 'reconnected\n');
});

test('a silent Server times out the handshake', async (t) => {
	const silent = net.createServer(() => {}).listen(0, '127.0.0.1');
	t.after(() => silent.close());
	await new Promise((resolve) => silent.once('listening', resolve));
	// SAFETY: a TCP server that listens has an AddressInfo.
	const { port } = silent.address() as AddressInfo;
	const error = await connectError({ port, readyTimeout: 500 });
	assert.deepEqual([error.code, error.level], ['HANDSHAKE_TIMEOUT', 'client-timeout']);
});

test('a channel nobody reads closes on overflow without holding the others', async (t) => {
	const client = await connected(t, { maxUnreadBytes: 1 << 20 });
	const unread = await exec(client, 'yes');
	unread.pause();
	const closed = new Promise((resolve) => unread.once('close', resolve));
	const start = Date.now();
	const other = await exec(client, 'echo other');
	const result = await collect(other);
	assert.equal(result.stdout, 'other\n');
	assert.ok(Date.now() - start < 1000);
	const code = await closed;
	assert.equal(code, null);
	assert.equal(unread.endReason, 'overflow');
});

test('unread error output counts in the limit', async (t) => {
	const client = await connected(t, { maxUnreadBytes: 1 << 20 });
	const channel = await exec(client, 'head -c 50000000 /dev/zero >&2; exit 5');
	channel.on('data', () => {});
	const code = await new Promise((resolve) => channel.once('close', resolve));
	assert.equal(code, null);
	assert.equal(channel.endReason, 'overflow');
});

test('destroying a channel closes it once, with an unknown result', async (t) => {
	const client = await connected(t);
	const channel = await exec(client, 'yes');
	const closes: Array<number | null> = [];
	channel.on('close', (code: number | null) => closes.push(code));
	channel.once('data', () => channel.destroy());
	channel.on('data', () => {});
	await sleep(500);
	assert.deepEqual(closes, [null]);
});

test('a write after the channel closed is dropped without an error', async (t) => {
	const client = await connected(t);
	const channel = await exec(client, 'true');
	const errors: Error[] = [];
	channel.on('error', (error) => errors.push(error));
	await collect(channel);
	channel.write('late');
	await sleep(50);
	assert.deepEqual(errors, []);
});

test('destroy() emits close and no error', async () => {
	const client = new Client();
	await new Promise((resolve, reject) => client.once('ready', resolve).once('error', reject).connect(base));
	const errors: Error[] = [];
	client.on('error', (error) => errors.push(error));
	const closed = new Promise((resolve) => client.once('close', resolve));
	client.destroy();
	await closed;
	await sleep(50);
	assert.deepEqual(errors, []);
});
