import { boringnodePreset } from '@boringnode/tooling/oxfmt';

export default boringnodePreset({
	ignorePatterns: ['build/**', 'target/**', 'npm/**', 'native.js', 'native.d.ts', '**/package.json'],
});
