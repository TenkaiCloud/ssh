// The Server of `test/start-sshd.sh`: run `eval "$(test/start-sshd.sh)"` before `yarn test`.
import { readFileSync } from 'node:fs';

export const port = Number(process.env.SSH_TEST_PORT ?? 2222);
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
