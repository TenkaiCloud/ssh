import { defineConfig } from 'oxlint';

// The core of the Tenkai monorepo's configuration, without its plugins of its own.
export default defineConfig({
	ignorePatterns: ['build/**', 'target/**', 'npm/**', 'native.js', 'native.d.ts'],
	plugins: ['typescript', 'node'],
	rules: {
		'curly': ['error', 'all'],
		'typescript/no-explicit-any': 'error',
		'typescript/no-non-null-assertion': 'error',
	},
});
