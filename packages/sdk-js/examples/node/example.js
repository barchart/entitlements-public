import process from 'node:process';

import EntitlementsGateway from '../../lib/gateway/EntitlementsGateway.js';
import EntitlementsJwtProvider from '../../lib/security/JwtProvider.js';

(async () => {
	let entitlementsJwtProvider = null;
	let entitlementsGateway = null;

	process.on('SIGINT', () => {
		console.log('Example: Processing SIGINT');

		if (entitlementsJwtProvider !== null) {
			entitlementsJwtProvider.dispose();
		}

		if (entitlementsGateway !== null) {
			entitlementsGateway.dispose();
		}

		console.log('Example: Node.js example script ending');

		process.exit();
	});

	process.on('unhandledRejection', (error) => {
		console.error('Unhandled Promise Rejection', error);
		console.trace();
	});

	process.on('uncaughtException', (error) => {
		console.error('Unhandled Error', error);
		console.trace();
	});

	const user = '00000000';
	const context = 'TGAM';
	const permissions = 'globe-unlimited';

	console.log(`Example: Configuring EntitlementsGateway to impersonate user [ ${user}/${context} ]`);

	const authorizationObserver = (request, response) => {
		console.log(`Example: Authorization observer notified.`);

		console.log(JSON.stringify(request, null, 2));
		console.log(JSON.stringify(response, null, 2));
	};

	entitlementsJwtProvider = EntitlementsJwtProvider.forDevelopment(user, context, permissions);
	entitlementsGateway = await EntitlementsGateway.forDevelopment(entitlementsJwtProvider, authorizationObserver);

	const operation = 'watchlist.exports.csv';
	const data = null;

	console.log(`Example: Requesting authorization for operation [ ${operation} ]`);

	const authorized = await entitlementsGateway.authorize(operation, data);

	if (authorized) {
		console.log(`Example: Authorization granted for operation [ ${operation} ]`);
	} else {
		console.log(`Example: Authorization denied for operation [ ${operation} ]`);
	}
})();
