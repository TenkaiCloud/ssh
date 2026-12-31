// The Server of `test/start-sshd.sh`: run `eval "$(test/start-sshd.sh)"` before `yarn test`.
import { createHash, generateKeyPairSync } from 'node:crypto';
import { readFileSync } from 'node:fs';

export const port = Number(process.env.SSH_TEST_PORT ?? 2222);

/** An sshd of the same container that offers only classical key exchange. */
export const classicalPort = port + 1;
export const keys = process.env.SSH_TEST_KEYS ?? new URL('.tmp', import.meta.url).pathname;

export const base = {
	host: '127.0.0.1',
	port,
	username: 'root',
	privateKey: readFileSync(`${keys}/client_key`, 'utf8'),
	hostKeyFingerprint: process.env.SSH_TEST_FINGERPRINT,
};

export const key = (name: string) => readFileSync(`${keys}/${name}`, 'utf8');
export const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/** A host key's fingerprint as `ssh-keygen -lf` prints it. */
export const fingerprintOf = (hostKey: Buffer) =>
	`SHA256:${createHash('sha256').update(hostKey).digest('base64').replace(/=+$/u, '')}`;

/** Non-OpenSSH PEM private keys that must be rejected with INVALID_KEY. */
export function nonOpenSshPrivateKeys(): string[] {
	return [
		generateKeyPairSync('ed25519', {
			privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
			publicKeyEncoding: { type: 'spki', format: 'pem' },
		}).privateKey,
	];
}
