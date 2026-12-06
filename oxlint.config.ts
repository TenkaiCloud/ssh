import { boringnodePreset } from '@boringnode/tooling/oxlint';

export default boringnodePreset({
	ignorePatterns: ['build/**', 'target/**', 'npm/**', 'native.js', 'native.d.ts'],
});
