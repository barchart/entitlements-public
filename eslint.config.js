export default [
	{
		files: [ 'packages/**/*.js' ],
		languageOptions: {
			globals: {
				console: 'readonly'
			}
		},
		rules: {
			'no-debugger': 'error',
			'no-duplicate-case': 'error',
			'no-dupe-class-members': 'error',
			'no-dupe-keys': 'error',
			'no-undef': 'error',
			'no-unreachable': 'error'
		}
	}
];
