// The promise API, run against the Server of `test/start-sshd.sh`.
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { once } from 'node:events';
import net, { type AddressInfo } from 'node:net';
import { Readable, Writable } from 'node:stream';
import { text } from 'node:stream/consumers';
import { finished, pipeline } from 'node:stream/promises';
import { test, type TestContext } from 'node:test';
import {
	connect,
	generateEcdsaP384KeyPair,
	generateEd25519KeyPair,
	SshError,
	type ConnectOptions,
	type HostKeyAlgorithm,
} from '../src/index.js';
import {
	base,
	classicalPort,
	corruptEcdsaP384Scalar,
	fingerprintOf,
	hostKeyFingerprints,
	hostKeyTypeOf,
	key,
	nonOpenSshPrivateKeys,
	sleep,
} from './server.js';

async function session(t: TestContext, options: Partial<ConnectOptions> = {}) {
	const connected = await connect({ ...base, ...options });
	t.after(() => connected.destroy());

	return connected;
}

async function connectError(options: Partial<ConnectOptions>) {
	try {
		const connected = await connect({ ...base, ...options });
		connected.destroy();
	} catch (error) {
		assert.ok(error instanceof SshError);

		return error;
	}

	throw new Error('it connected');
}

test('negotiates a post-quantum key exchange', async (t) => {
	const connected = await session(t);
	assert.match(connected.kex, /^(sntrup761x25519-sha512(@openssh\.com)?|mlkem768x25519-sha256)$/u);
});

test('exec resolves with the output and exit of a command that fails', async (t) => {
	const connected = await session(t);
	const result = await connected.exec('cat; echo err >&2; exit 4', { input: 'from stdin' });
	assert.deepEqual(result, { exitCode: 4, signal: null, stdout: 'from stdin', stderr: 'err\n', truncated: false });
});

test('exec ends stdin when there is no input', async (t) => {
	const connected = await session(t);
	const result = await connected.exec('cat; echo done');
	assert.equal(result.stdout, 'done\n');
});

test('exec reads its input from a stream', async (t) => {
	const input = Readable.from([Buffer.alloc(1 << 20, 97), Buffer.alloc(1 << 20, 97)]);
	const connected = await session(t);
	const result = await connected.exec('wc -c', { input });
	assert.equal(result.stdout.trim(), String(2 << 20));
});

test('exec releases a streaming input when the command exits without reading it', async (t) => {
	const connected = await session(t);

	const input = new Readable({
		read() {
			this.push(Buffer.alloc(65536));
		},
	});

	const result = await connected.exec('true', { input });
	assert.equal(result.exitCode, 0);
	assert.equal(input.destroyed, true);
	assert.equal(input.listenerCount('error'), 0);
});

test('exec reports the signal that ended a command', async (t) => {
	const connected = await session(t);
	const result = await connected.exec('kill -KILL $$');
	assert.deepEqual([result.exitCode, result.signal], [null, 'SIGKILL']);
});

test('maxOutputBytes keeps the start of each stream and drops the rest', async (t) => {
	const connected = await session(t);

	const result = await connected.exec('head -c 5000000 /dev/zero | tr "\\0" a; echo err >&2', {
		maxOutputBytes: 1000,
	});

	assert.deepEqual([result.stdout.length, result.stderr, result.truncated, result.exitCode], [1000, 'err\n', true, 0]);
});

test('an aborted exec rejects with AbortError and leaves the session usable', async (t) => {
	const connected = await session(t);
	const error = await connected.exec('sleep 30', { signal: AbortSignal.timeout(200) }).catch((e: Error) => e);
	assert.ok(error instanceof SshError);
	assert.deepEqual([error.name, error.code], ['AbortError', 'ABORTED']);
	const after = await connected.exec('echo after');
	assert.equal(after.stdout, 'after\n');
});

test('spawn hands over a channel, on a pseudo-terminal that resizes', async (t) => {
	const connected = await session(t);

	await using terminal = await connected.spawn(`sh -c 'stty size; read l; stty size'`, {
		pty: { rows: 24, cols: 80 },
	});

	let seen = '';
	terminal.on('data', (data: Buffer) => {
		seen += data;

		if (/24 80/u.test(seen) && !seen.includes('x')) {
			terminal.resize({ rows: 40, cols: 120 });
			setTimeout(() => terminal.write('x\r'), 200);
		}
	});
	const exit = await terminal.exit;
	assert.deepEqual(exit, { exitCode: 0, signal: null });
	assert.match(seen, /40 120/u);
});

test('await using destroys a channel still running', async (t) => {
	const connected = await session(t);
	let exit;
	{
		await using channel = await connected.spawn('sleep 30');
		exit = channel.exit;
	}

	const ended = await exit;
	assert.deepEqual(ended, { exitCode: null, signal: null });
});

test('await using ends a channel whose command exited while its output was unread', { timeout: 5000 }, async (t) => {
	const connected = await session(t);
	let exit;
	{
		await using channel = await connected.spawn('echo unread; exit 3');
		exit = channel.exit;
		await new Promise((resolve) => setTimeout(resolve, 300));
	}

	const ended = await exit;
	assert.deepEqual(ended, { exitCode: 3, signal: null });
});

test('stdout keeps flowing while error output waits unread', { timeout: 5000 }, async (t) => {
	const connected = await session(t);
	await using channel = await connected.spawn('head -c 5000000 /dev/zero >&2; echo out; sleep 30');
	let stdout = '';

	for await (const chunk of channel) {
		stdout += chunk;

		if (stdout.includes('out')) {
			break;
		}
	}

	assert.equal(stdout, 'out\n');
});

test('a Unix socket of the Server carries data both ways', async (t) => {
	const connected = await session(t);
	await using socket = await connected.openUnixSocket('/tmp/echo.sock');
	socket.write('ping');
	const echoed = await new Promise((resolve) => socket.once('data', resolve));
	assert.equal(String(echoed), 'ping');
});

test('openTcpSocket reads the response after ending its writable side', { timeout: 5000 }, async (t) => {
	const connected = await session(t);
	await using socket = await connected.openTcpSocket('127.0.0.1', 8080, { sourcePort: 65535 });
	// The server runs wc -c, which only answers after EOF.
	socket.end('hello');
	const response = await text(socket);
	assert.equal(response, '5\n');
	await socket.exit;
	assert.equal(socket.endReason, 'closed');
	await finished(socket);
});

test('openTcpSocket fails a slow pipeline on overflow without blocking exec', { timeout: 10000 }, async (t) => {
	const connected = await session(t, { maxUnreadBytes: 1 << 20 });
	const socket = await connected.openTcpSocket('127.0.0.1', 8081);

	const slow = new Writable({
		highWaterMark: 1,
		write(_chunk, _encoding, done) {
			setTimeout(done, 100);
		},
	});

	const failed = assert.rejects(pipeline(socket, slow), { name: 'SshError', code: 'CHANNEL_OVERFLOW' });
	const other = await connected.exec('echo other');
	assert.equal(other.stdout, 'other\n');
	await failed;
	assert.equal(socket.endReason, 'overflow');
	assert.equal(slow.writableFinished, false);
});

test(
	'destroying the session interrupts both sockets without reporting a remote failure',
	{ timeout: 5000 },
	async (t) => {
		const connected = await session(t);
		const tcp = await connected.openTcpSocket('127.0.0.1', 8080);
		const unix = await connected.openUnixSocket('/tmp/echo.sock');
		const reads = [tcp, unix].map((socket) => assert.rejects(text(socket), { code: 'ERR_STREAM_PREMATURE_CLOSE' }));
		connected.destroy();
		await Promise.all(reads);
	},
);

async function proxiedSession(t: TestContext) {
	const proxy = net.createServer().listen(0, '127.0.0.1');
	t.after(() => proxy.close());
	await once(proxy, 'listening');
	// SAFETY: the proxy listens on a TCP port.
	const { port } = proxy.address() as AddressInfo;
	const connecting = session(t, { port });
	const client = await new Promise<net.Socket>((resolve) => proxy.once('connection', resolve));
	const server = net.connect(base.port, base.host);
	t.after(() => {
		client.destroy();
		server.destroy();
	});
	client.pipe(server).pipe(client);
	const connected = await connecting;

	return { connected, server, client };
}

test('losing the SSH connection interrupts both sockets with CONNECTION_LOST', { timeout: 5000 }, async (t) => {
	const { connected, client } = await proxiedSession(t);
	const tcp = await connected.openTcpSocket('127.0.0.1', 8080);
	const unix = await connected.openUnixSocket('/tmp/echo.sock');
	const reads = [tcp, unix].map((socket) => assert.rejects(text(socket), { code: 'CONNECTION_LOST' }));
	client.destroy();
	await Promise.all(reads);
});

test('openTcpSocket aborts while the server reply is pending', { timeout: 5000 }, async (t) => {
	const { connected, server } = await proxiedSession(t);

	// Hold the server's confirmation until the caller gives up.
	server.pause();
	const controller = new AbortController();
	const opening = connected.openTcpSocket('127.0.0.1', 8080, { signal: controller.signal });
	await once(server, 'readable');
	controller.abort();
	await assert.rejects(opening, { code: 'ABORTED' });
	server.resume();
	const result = await connected.exec('echo reused');
	assert.equal(result.stdout, 'reused\n');
});

test('aborting openTcpSocket closes the forwarded stream', { timeout: 5000 }, async (t) => {
	const connected = await session(t);
	const controller = new AbortController();
	await using socket = await connected.openTcpSocket('localhost', 8080, { signal: controller.signal });
	controller.abort();
	await socket.exit;
	assert.equal(socket.endReason, 'destroyed');
	await assert.rejects(connected.openTcpSocket('localhost', 8080, { signal: controller.signal }), { code: 'ABORTED' });
});

test('openTcpSocket distinguishes invalid arguments from server refusals', async (t) => {
	const connected = await session(t);

	await assert.rejects(connected.openTcpSocket('', 8080), { code: 'INVALID_ARGUMENT' });
	await assert.rejects(connected.openTcpSocket('localhost', 8080, { sourceAddress: 'invalid' }), {
		code: 'INVALID_ARGUMENT',
	});

	for (const port of [0, -1, 8080.5, 65536, NaN]) {
		await assert.rejects(connected.openTcpSocket('127.0.0.1', port), {
			code: 'INVALID_ARGUMENT',
			message: /destination port/u,
		});
	}

	for (const sourcePort of [-1, 0.5, 65536, NaN]) {
		await assert.rejects(connected.openTcpSocket('127.0.0.1', 8080, { sourcePort }), {
			code: 'INVALID_ARGUMENT',
			message: /source port/u,
		});
	}
});

test('a channel nobody reads closes on overflow without holding the others', async (t) => {
	const connected = await session(t, { maxUnreadBytes: 1 << 20 });
	const unread = await connected.spawn('yes');
	unread.pause();
	const start = Date.now();
	const other = await connected.exec('echo other');
	assert.equal(other.stdout, 'other\n');
	assert.ok(Date.now() - start < 1000);
	const exit = await unread.exit;
	assert.deepEqual(exit, { exitCode: null, signal: null });
	assert.equal(unread.endReason, 'overflow');
});

test('a socket of Node can be handed over', async (t) => {
	const sock = net.connect({ host: '127.0.0.1', port: base.port });
	const connected = await session(t, { host: undefined, sock });
	const result = await connected.exec('echo over sock');
	assert.equal(result.stdout, 'over sock\n');
});

test('close() ends the session cleanly, and await using closes it', async () => {
	let closed;
	let socket;
	{
		await using connected = await connect(base);
		socket = await connected.openTcpSocket('127.0.0.1', 8080);
		closed = connected.closed;
	}

	const reason = await closed;
	assert.equal(reason, null);
	await socket.exit;
	await assert.rejects(finished(socket), { code: 'ERR_STREAM_PREMATURE_CLOSE' });
});

test('OpenSSH authenticates a fresh Ed25519 pair generated by the client', async (t) => {
	const { publicKey, privateKey } = generateEd25519KeyPair();
	assert.ok(/^ssh-ed25519 [A-Za-z0-9+/]{68}$/u.test(publicKey));
	assert.ok(publicKey !== generateEd25519KeyPair().publicKey);

	const admin = await session(t);
	const added = await admin.exec('cat >> .ssh/authorized_keys', { input: `${publicKey} generated-test-key\n` });
	assert.equal(added.exitCode, 0);

	try {
		await session(t, { privateKey });
	} finally {
		const removed = await admin.exec("sed -i '/ generated-test-key$/d' .ssh/authorized_keys");
		assert.equal(removed.exitCode, 0);
	}
});

test('OpenSSH authenticates a fresh ECDSA P-384 pair generated by the client', async (t) => {
	const { publicKey, privateKey } = generateEcdsaP384KeyPair();
	assert.match(publicKey, /^ecdsa-sha2-nistp384 [A-Za-z0-9+/]+={0,2}$/u);
	assert.notEqual(publicKey, generateEcdsaP384KeyPair().publicKey);

	const admin = await session(t);

	const derived = await admin.exec(
		'umask 077 && cat > /tmp/check-ecdsa-p384.key && ssh-keygen -y -P "" -f /tmp/check-ecdsa-p384.key; status=$?; rm -f /tmp/check-ecdsa-p384.key; exit $status',
		{ input: privateKey },
	);

	assert.equal(derived.exitCode, 0);
	assert.equal(derived.stdout, `${publicKey}\n`);

	const added = await admin.exec('cat >> .ssh/authorized_keys', { input: `${publicKey} generated-ecdsa-p384-key\n` });
	assert.equal(added.exitCode, 0);

	try {
		const connected = await session(t, { privateKey });
		assert.match(connected.kex, /^(sntrup761x25519-sha512(@openssh\.com)?|mlkem768x25519-sha256)$/u);
		const result = await connected.exec('echo ecdsa-p384-generated');
		assert.equal(result.stdout, 'ecdsa-p384-generated\n');
	} finally {
		const removed = await admin.exec("sed -i '/ generated-ecdsa-p384-key$/d' .ssh/authorized_keys");
		assert.equal(removed.exitCode, 0);
	}
});

test('OpenSSH authenticates an ECDSA P-384 client key over post-quantum key exchange', async (t) => {
	for (const privateKey of [key('client_ecdsa_p384_key'), Buffer.from(key('client_ecdsa_p384_key'))]) {
		const connected = await session(t, { privateKey });
		assert.match(connected.kex, /^(sntrup761x25519-sha512(@openssh\.com)?|mlkem768x25519-sha256)$/u);
		const result = await connected.exec('echo ecdsa-p384');
		assert.equal(result.stdout, 'ecdsa-p384\n');
	}

	const refused = await connectError({ privateKey: key('unknown_ecdsa_p384_key') });
	assert.deepEqual([refused.code, refused.level], ['CLIENT_AUTHENTICATION', 'client-authentication']);
});

test('connect rejects a key it cannot use before any connection', async () => {
	const encrypted = key('encrypted_ecdsa_p384_key');

	await assert.rejects(
		connect({ ...base, host: '192.0.2.1', privateKey: encrypted }),
		(error: Error) => error instanceof SshError && error.code === 'INVALID_KEY' && /encrypted/iu.test(error.message),
	);

	for (const privateKey of [
		key('rsa_key'),
		key('ecdsa_p256_key'),
		key('ecdsa_p521_key'),
		encrypted,
		...nonOpenSshPrivateKeys(),
		corruptEcdsaP384Scalar(key('client_ecdsa_p384_key')),
		'not a key',
	]) {
		// 192.0.2.1 never answers: reaching it would time out the test.
		await assert.rejects(
			connect({ ...base, host: '192.0.2.1', privateKey }),
			(error: Error) =>
				error instanceof SshError && error.code === 'INVALID_KEY' && !/PRIVATE KEY/u.test(error.message),
		);
	}
});

test('connect negotiates the selected host key algorithm and defaults to ssh-ed25519', async (t) => {
	const cases: Array<{
		algorithm?: HostKeyAlgorithm;
		expectedWireType: string;
		expectedFingerprint: string | undefined;
	}> = [
		{
			algorithm: undefined,
			expectedWireType: 'ssh-ed25519',
			expectedFingerprint: hostKeyFingerprints['ssh-ed25519'],
		},
		{
			algorithm: 'ssh-ed25519',
			expectedWireType: 'ssh-ed25519',
			expectedFingerprint: hostKeyFingerprints['ssh-ed25519'],
		},
		{
			algorithm: 'ecdsa-sha2-nistp384',
			expectedWireType: 'ecdsa-sha2-nistp384',
			expectedFingerprint: hostKeyFingerprints['ecdsa-sha2-nistp384'],
		},
		{
			algorithm: 'rsa-sha2-512',
			expectedWireType: 'ssh-rsa',
			expectedFingerprint: hostKeyFingerprints['rsa-sha2-512'],
		},
	];

	for (const { algorithm, expectedWireType, expectedFingerprint } of cases) {
		assert.ok(expectedFingerprint, `missing fingerprint for ${algorithm ?? 'default'}`);

		const byFingerprint = await session(t, {
			hostKeyAlgorithm: algorithm,
			hostKeyFingerprint: expectedFingerprint,
			privateKey: key('client_ecdsa_p384_key'),
		});

		assert.match(byFingerprint.kex, /^(sntrup761x25519-sha512(@openssh\.com)?|mlkem768x25519-sha256)$/u);

		let seenWireType: string | undefined;
		await session(t, {
			hostKeyAlgorithm: algorithm,
			hostKeyFingerprint: undefined,
			hostVerifier: (hostKey) => {
				seenWireType = hostKeyTypeOf(hostKey);

				return fingerprintOf(hostKey) === expectedFingerprint;
			},
		});
		assert.equal(seenWireType, expectedWireType);
	}

	// Pinning an Ed25519 fingerprint fails when negotiating ECDSA P-384 or RSA SHA2-512.
	for (const hostKeyAlgorithm of ['ecdsa-sha2-nistp384', 'rsa-sha2-512'] as const) {
		const rejected = await connectError({
			hostKeyAlgorithm,
			hostKeyFingerprint: hostKeyFingerprints['ssh-ed25519'],
		});

		assert.equal(rejected.code, 'HOST_KEY_REJECTED');
	}
});

test('connect rejects an unsupported hostKeyAlgorithm before connecting and destroys sock', async () => {
	for (const hostKeyAlgorithm of ['ssh-rsa', 'ecdsa-sha2-nistp256', '']) {
		await assert.rejects(
			connect({
				...base,
				host: '192.0.2.1',
				// SAFETY: testing invalid runtime arguments from JavaScript callers.
				hostKeyAlgorithm: hostKeyAlgorithm as HostKeyAlgorithm,
			}),
			{ name: 'SshError', code: 'INVALID_ARGUMENT' },
		);
	}

	const sock = net.connect({ host: '127.0.0.1', port: base.port });
	await assert.rejects(
		connect({
			...base,
			host: undefined,
			sock,
			// SAFETY: testing invalid runtime arguments from JavaScript callers.
			hostKeyAlgorithm: 'ssh-rsa' as HostKeyAlgorithm,
		}),
		{ name: 'SshError', code: 'INVALID_ARGUMENT' },
	);
	assert.equal(sock.destroyed, true);
});

test('connect rejects a wrong host key, and only a synchronous true from hostVerifier trusts the Server', async (t) => {
	const rejected = await connectError({ hostKeyFingerprint: 'SHA256:wrong' });
	assert.equal(rejected.code, 'HOST_KEY_REJECTED');
	// oxlint-disable anti-slop/no-chained-type-assertions -- these verifiers break the contract on purpose.
	// SAFETY: these verifiers break the contract on purpose.
	const wrong = [async () => true, () => 1] as unknown as Array<(hostKey: Buffer) => boolean>;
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
	await session(t, {
		hostKeyFingerprint: undefined,
		hostVerifier: (hostKey) => fingerprintOf(hostKey) === base.hostKeyFingerprint,
	});
});

test('connect rejects with ABORTED when its signal aborts while the handshake answer waits for the event loop', async () => {
	const controller = new AbortController();
	const connecting = connect({ ...base, signal: controller.signal });
	const until = Date.now() + 500;

	while (Date.now() < until) {
		// Spins while the handshake ends.
	}

	controller.abort();

	const outcome = await connecting.then(
		(session) => {
			session.destroy();

			return 'connected';
		},
		(error: SshError) => error.code,
	);

	assert.equal(outcome, 'ABORTED');
});

test('connect destroys the socket it was handed when it fails before using it', async () => {
	const sock = net.connect({ host: '127.0.0.1', port: base.port });
	const error = await connectError({ host: undefined, sock, signal: AbortSignal.abort() });
	assert.equal(error.code, 'ABORTED');
	assert.equal(sock.destroyed, true);
});

test('connect refuses a Server without hybrid post-quantum key exchange', async () => {
	const error = await connectError({ port: classicalPort });
	assert.equal(error.code, 'WEAK_KEX');
});

test('exec rejects with ABORTED when its signal aborts while the open answer waits for the event loop', async (t) => {
	const connected = await session(t);
	const controller = new AbortController();
	const running = connected.exec('sleep 600', { signal: controller.signal });

	// The event loop is busy while the Server answers: the answer waits in Node's queue.
	for (const until = Date.now() + 200; Date.now() < until;) {}

	controller.abort();

	const outcome = await Promise.race([
		running.then(
			() => 'resolved',
			(error: SshError) => error.code,
		),
		sleep(3000).then(() => 'still running 3 s after the abort'),
	]);

	assert.equal(outcome, 'ABORTED');
});

test('the exit of a command without output settles with nobody reading', { timeout: 5000 }, async (t) => {
	const connected = await session(t);
	const channel = await connected.spawn('true');
	const exit = await channel.exit;
	assert.deepEqual(exit, { exitCode: 0, signal: null });
	await finished(channel);
});

test("the Server's EOF ends the error output too", { timeout: 5000 }, async (t) => {
	const connected = await session(t);
	const channel = await connected.spawn('exec 1>&- 2>&-; cat >/dev/null');
	// A caller that ends its input once both outputs ended.
	channel.stderr.once('end', () => channel.end());
	channel.resume();
	channel.stderr.resume();
	const exit = await channel.exit;
	assert.deepEqual(exit, { exitCode: 0, signal: null });
});

test('unread error output counts each byte once against the limit', { timeout: 5000 }, async (t) => {
	const connected = await session(t, { maxUnreadBytes: 65_536 });
	const channel = await connected.spawn('head -c 32768 /dev/zero >&2; sleep 0.3; head -c 32768 /dev/zero >&2');
	channel.resume();
	const exit = await channel.exit;
	assert.deepEqual(exit, { exitCode: 0, signal: null });
	assert.equal(channel.stderr.readableLength, 65_536);
});

test('connect rejects a refused user key as client-authentication', async () => {
	const error = await connectError({ privateKey: key('unknown_key') });
	assert.deepEqual([error.code, error.level], ['CLIENT_AUTHENTICATION', 'client-authentication']);
});

test('connect times out on a silent Server, and aborts on its signal', async (t) => {
	const silent = net.createServer(() => {}).listen(0, '127.0.0.1');
	t.after(() => silent.close());
	await new Promise((resolve) => silent.once('listening', resolve));
	// SAFETY: a TCP server that listens has an AddressInfo.
	const port = (silent.address() as AddressInfo).port;
	const timeout = await connectError({ port, readyTimeout: 500 });
	assert.deepEqual([timeout.code, timeout.level], ['HANDSHAKE_TIMEOUT', 'client-timeout']);
	const aborted = await connectError({ port, signal: AbortSignal.timeout(300) });
	assert.deepEqual([aborted.name, aborted.code], ['AbortError', 'ABORTED']);
});

test('the process exits once the session closed, and not before', async () => {
	const script = `
		import { connect } from '../src/index.js';
		const session = await connect(${JSON.stringify(base)});
		setTimeout(async () => {
			console.log((await session.exec('echo late')).stdout.trim());
			await session.close();
		}, 300);
	`;

	const output = await new Promise<string>((resolve, reject) =>
		execFile(
			process.execPath,
			// Only the TypeScript loader of the test run, so the script imports the module the test does.
			[...process.execArgv.filter((flag) => flag.startsWith('--import')), '--input-type=module', '-e', script],
			{ cwd: import.meta.dirname, timeout: 10_000 },
			(error, stdout) => (error ? reject(error) : resolve(stdout)),
		),
	);

	assert.equal(output.trim(), 'late');
});
