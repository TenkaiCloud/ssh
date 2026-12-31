// The Server of `test/start-sshd.sh`: run `eval "$(test/start-sshd.sh)"` before `yarn test`.
import { createHash, generateKeyPairSync } from 'node:crypto';
import { readFileSync } from 'node:fs';

export const port = Number(process.env.SSH_TEST_PORT ?? 2222);

/** An sshd of the same container that offers only classical key exchange. */
export const classicalPort = port + 1;
export const keys = process.env.SSH_TEST_KEYS ?? new URL('.tmp', import.meta.url).pathname;

export const hostKeyFingerprints = {
	'ssh-ed25519': process.env.SSH_TEST_FINGERPRINT,
	'ecdsa-sha2-nistp384': process.env.SSH_TEST_ECDSA_P384_FINGERPRINT,
	'rsa-sha2-512': process.env.SSH_TEST_RSA_FINGERPRINT,
} as const;

export const base = {
	host: '127.0.0.1',
	port,
	username: 'root',
	privateKey: readFileSync(`${keys}/client_key`, 'utf8'),
	hostKeyFingerprint: hostKeyFingerprints['ssh-ed25519'],
};

export const key = (name: string) => readFileSync(`${keys}/${name}`, 'utf8');
export const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/** A host key's fingerprint as `ssh-keygen -lf` prints it. */
export const fingerprintOf = (hostKey: Buffer) =>
	`SHA256:${createHash('sha256').update(hostKey).digest('base64').replace(/=+$/u, '')}`;

/** The SSH wire-format key type at the start of a host key blob. */
export function hostKeyTypeOf(hostKey: Buffer): string {
	const length = hostKey.readUInt32BE(0);

	return hostKey.subarray(4, 4 + length).toString('utf8');
}

/** Non-OpenSSH PEM private keys that must be rejected with INVALID_KEY. */
export function nonOpenSshPrivateKeys(): string[] {
	return [
		generateKeyPairSync('ec', {
			namedCurve: 'P-384',
			privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
			publicKeyEncoding: { type: 'spki', format: 'pem' },
		}).privateKey,
		generateKeyPairSync('ec', {
			namedCurve: 'P-384',
			privateKeyEncoding: { type: 'sec1', format: 'pem' },
			publicKeyEncoding: { type: 'spki', format: 'pem' },
		}).privateKey,
		generateKeyPairSync('ed25519', {
			privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
			publicKeyEncoding: { type: 'spki', format: 'pem' },
		}).privateKey,
	];
}

/** Corrupts the private scalar of an unencrypted OpenSSH ECDSA P-384 key while keeping its framing and public key intact. */
export function corruptEcdsaP384Scalar(opensshKey: string): string {
	const header = '-----BEGIN OPENSSH PRIVATE KEY-----';
	const footer = '-----END OPENSSH PRIVATE KEY-----';

	const base64 = opensshKey
		.trim()
		.split(/\r?\n/u)
		.filter((line) => line !== header && line !== footer)
		.join('');

	const bytes = Buffer.from(base64, 'base64');

	const skipString = (offset: number) => offset + 4 + bytes.readUInt32BE(offset);

	let offset = Buffer.byteLength('openssh-key-v1\0');
	offset = skipString(offset); // ciphername
	offset = skipString(offset); // kdfname
	offset = skipString(offset); // kdfoptions
	offset += 4; // nkeys
	offset = skipString(offset); // outer public key
	offset += 4; // private section length
	offset += 8; // checkint1 + checkint2
	offset = skipString(offset); // keytype
	offset = skipString(offset); // curve
	offset = skipString(offset); // public point Q
	const scalarLength = bytes.readUInt32BE(offset);
	const lastScalarByte = offset + 4 + scalarLength - 1;
	bytes[lastScalarByte] = (bytes[lastScalarByte] ?? 0) ^ 1;

	const lines = bytes.toString('base64').match(/.{1,70}/gu) ?? [];

	return `${header}\n${lines.join('\n')}\n${footer}\n`;
}
