// The promise API, run against the Server of `test/start-sshd.sh`.
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import net, { type AddressInfo } from 'node:net';
import { Readable } from 'node:stream';
import { test, type TestContext } from 'node:test';
import { connect, SshError, type ConnectOptions } from '../src/index.js';
import { base, key } from './server.js';

async function session(t: TestContext, options: Partial<ConnectOptions> = {}) {
	const connected = await connect({ ...base, ...options });
	t.after(() => connected.destroy());

	return connected;
}

async function connectError(options: Partial<ConnectOptions>) {
	try {
		(await connect({ ...base, ...options })).destroy();
	} catch (error) {
		assert.ok(error instanceof SshError);

		return error;
	}
	throw new Error('it connected');
}

test('negotiates a post-quantum key exchange', async (t) => {
	assert.match((await session(t)).kex, /^(sntrup761x25519-sha512(@openssh\.com)?|mlkem768x25519-sha256)$/u);
});

test('exec resolves with the output and exit of a command that fails', async (t) => {
	const result = await (await session(t)).exec('cat; echo err >&2; exit 4', { input: 'from stdin' });
	assert.deepEqual(result, { exitCode: 4, signal: null, stdout: 'from stdin', stderr: 'err\n', truncated: false });
});

test('exec ends stdin when there is no input', async (t) => {
	assert.equal((await (await session(t)).exec('cat; echo done')).stdout, 'done\n');
});

test('exec reads its input from a stream', async (t) => {
	const input = Readable.from([Buffer.alloc(1 << 20, 97), Buffer.alloc(1 << 20, 97)]);
	assert.equal((await (await session(t)).exec('wc -c', { input })).stdout.trim(), String(2 << 20));
});

test('exec reports the signal that ended a command', async (t) => {
	const result = await (await session(t)).exec('kill -KILL $$');
	assert.deepEqual([result.exitCode, result.signal], [null, 'SIGKILL']);
});

test('maxOutputBytes keeps the start of each stream and drops the rest', async (t) => {
	const result = await (
		await session(t)
	).exec('head -c 5000000 /dev/zero | tr "\\0" a; echo err >&2', {
		maxOutputBytes: 1000,
	});
	assert.deepEqual([result.stdout.length, result.stderr, result.truncated, result.exitCode], [1000, 'err\n', true, 0]);
});

test('an aborted exec rejects with AbortError and leaves the session usable', async (t) => {
	const connected = await session(t);
	const error = await connected.exec('sleep 30', { signal: AbortSignal.timeout(200) }).catch((e: unknown) => e);
	assert.ok(error instanceof SshError);
	assert.deepEqual([error.name, error.code], ['AbortError', 'ABORTED']);
	assert.equal((await connected.exec('echo after')).stdout, 'after\n');
});

test('spawn hands over a channel, on a pseudo-terminal that resizes', async (t) => {
	await using terminal = await (
		await session(t)
	).spawn(`sh -c 'stty size; read l; stty size'`, {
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
	assert.deepEqual(await terminal.exit, { exitCode: 0, signal: null });
	assert.match(seen, /40 120/u);
});

test('await using destroys a channel still running', async (t) => {
	const connected = await session(t);
	let exit;
	{
		await using channel = await connected.spawn('sleep 30');
		exit = channel.exit;
	}
	assert.deepEqual(await exit, { exitCode: null, signal: null });
});

test('await using ends a channel whose command exited while its output was unread', { timeout: 5000 }, async (t) => {
	const connected = await session(t);
	let exit;
	{
		await using channel = await connected.spawn('echo unread; exit 3');
		exit = channel.exit;
		await new Promise((resolve) => setTimeout(resolve, 300));
	}
	assert.deepEqual(await exit, { exitCode: 3, signal: null });
});

test('stdout keeps flowing while error output waits unread', { timeout: 5000 }, async (t) => {
	await using channel = await (await session(t)).spawn('head -c 5000000 /dev/zero >&2; echo out; sleep 30');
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
	await using socket = await (await session(t)).openUnixSocket('/tmp/echo.sock');
	socket.write('ping');
	assert.equal(String(await new Promise((resolve) => socket.once('data', resolve))), 'ping');
});

test('a channel nobody reads closes on overflow without holding the others', async (t) => {
	const connected = await session(t, { maxUnreadBytes: 1 << 20 });
	const unread = await connected.spawn('yes');
	unread.pause();
	const start = Date.now();
	assert.equal((await connected.exec('echo other')).stdout, 'other\n');
	assert.ok(Date.now() - start < 1000);
	assert.deepEqual(await unread.exit, { exitCode: null, signal: null });
	assert.equal(unread.endReason, 'overflow');
});

test('a socket of Node can be handed over', async (t) => {
	const sock = net.connect({ host: '127.0.0.1', port: base.port });
	assert.equal((await (await session(t, { host: undefined, sock })).exec('echo over sock')).stdout, 'over sock\n');
});

test('close() ends the session cleanly, and await using closes it', async () => {
	let closed;
	{
		await using connected = await connect(base);
		closed = connected.closed;
	}
	assert.equal(await closed, null);
});

test('connect rejects a key it cannot use before any connection', async () => {
	for (const privateKey of [key('rsa_key'), 'not a key']) {
		// 192.0.2.1 never answers: reaching it would time out the test.
		await assert.rejects(
			connect({ ...base, host: '192.0.2.1', privateKey }),
			(error: unknown) =>
				error instanceof SshError && error.code === 'INVALID_KEY' && !/PRIVATE KEY/u.test(error.message),
		);
	}
});

test('connect rejects a wrong host key, and only a synchronous true from hostVerifier trusts the Server', async (t) => {
	assert.equal((await connectError({ hostKeyFingerprint: 'SHA256:wrong' })).code, 'HOST_KEY_REJECTED');
	// SAFETY: these verifiers break the contract on purpose.
	const wrong = [async () => true, () => 1] as unknown as Array<(hostKey: Buffer) => boolean>;
	for (const hostVerifier of wrong) {
		assert.equal((await connectError({ hostKeyFingerprint: undefined, hostVerifier })).code, 'HOST_KEY_REJECTED');
	}
	const thrown = await connectError({
		hostKeyFingerprint: undefined,
		hostVerifier: () => {
			throw new Error('verifier threw');
		},
	});
	assert.equal((thrown.cause as Error).message, 'verifier threw');
	await session(t, { hostKeyFingerprint: undefined, hostVerifier: (hostKey) => Buffer.isBuffer(hostKey) });
});

test('connect rejects a refused user key as client-authentication', async () => {
	const error = await connectError({ privateKey: key('unknown_key') });
	assert.deepEqual([error.code, error.level], ['CLIENT_AUTHENTICATION', 'client-authentication']);
});

test('connect times out on a silent Server, and aborts on its signal', async (t) => {
	const silent = net.createServer(() => {}).listen(0, '127.0.0.1');
	t.after(() => silent.close());
	await new Promise((resolve) => silent.once('listening', resolve));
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
