// The ssh2-shaped client, run against the Server of `test/start-sshd.sh`.
import assert from 'node:assert/strict';
import net, { type AddressInfo } from 'node:net';
import { test, type TestContext } from 'node:test';
import { Client, SshError, type Channel, type ConnectConfig } from '../src/ssh2.js';
import { base, fingerprintOf, key, port, sleep } from './server.js';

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

test('a stream to a Unix socket of the Server carries data both ways', async (t) => {
	const client = await connected(t);

	const stream = await new Promise<Channel>((resolve, reject) =>
		client.openssh_forwardOutStreamLocal('/tmp/echo.sock', (error, channel) =>
			error ? reject(error) : resolve(channel),
		),
	);

	stream.write('ping');
	const [echo] = await Promise.all([new Promise((resolve) => stream.once('data', resolve))]);
	assert.equal(String(echo), 'ping');
	stream.destroy();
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
	for (const privateKey of [key('rsa_key'), 'not a key', 42]) {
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

test('a key as a Buffer connects', async (t) => {
	await connected(t, { privateKey: Buffer.from(base.privateKey) });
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
