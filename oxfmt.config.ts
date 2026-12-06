export default {
	$schema: './node_modules/oxfmt/configuration_schema.json',
	arrowParens: 'always',
	bracketSpacing: true,
	ignorePatterns: ['build/**', 'target/**', 'npm/**', 'native.js', 'native.d.ts', '**/package.json'],
	printWidth: 120,
	quoteProps: 'consistent',
	semi: true,
	singleQuote: true,
	sortImports: {
		groups: ['side_effect', 'builtin', 'external', 'internal', 'parent', 'sibling', 'index', 'type', 'unknown'],
		internalPattern: ['#'],
		newlinesBetween: false,
		order: 'asc',
	},
	trailingComma: 'all',
	useTabs: true,
};
