import * as assert from '@barchart/common-js/lang/assert.js';
import Disposable from '@barchart/common-js/lang/Disposable.js';
import Enum from '@barchart/common-js/lang/Enum.js';
import * as is from '@barchart/common-js/lang/is.js';

import EndpointBuilder from '@barchart/common-js/api/http/builders/EndpointBuilder.js';
import Gateway from '@barchart/common-js/api/http/Gateway.js';
import ProtocolType from '@barchart/common-js/api/http/definitions/ProtocolType.js';
import ErrorInterceptor from '@barchart/common-js/api/http/interceptors/ErrorInterceptor.js';
import FailureReason from '@barchart/common-js/api/failures/FailureReason.js';
import FailureType from '@barchart/common-js/api/failures/FailureType.js';
import RequestInterceptor from '@barchart/common-js/api/http/interceptors/RequestInterceptor.js';
import ResponseInterceptor from '@barchart/common-js/api/http/interceptors/ResponseInterceptor.js';
import VerbType from '@barchart/common-js/api/http/definitions/VerbType.js';

import Configuration from '../common/Configuration.js';
import JwtProvider from '../security/JwtProvider.js';

const REST_API_SECURE_PROTOCOL = 'https';
const REST_API_SECURE_PORT = 443;

const REFRESH_INTERVAL_MILLISECONDS = 10 * 60 * 1000;

/**
 * The **central component of the SDK**. It is responsible for connecting to Barchart's
 * Entitlements Service. It can be used to query, edit, and delete entitlements.
 *
 * @public
 * @exported
 * @param {String} protocol - The protocol of the Entitlement web service (either http or https).
 * @param {String} host - The hostname of the Entitlements web service.
 * @param {Number} port - The TCP port number of the Entitlements web service.
 * @param {String} environment - A description of the environment we're connecting to.
 * @extends {Disposable}
 */
export default class EntitlementsGateway extends Disposable {
	constructor(protocol, host, port, environment) {
		super();

		this._environment = environment;

		this._jwtProvider = null;
		this._authorizationObserver = null;

		this._started = false;
		this._startPromise = null;

		this._authorizerCachePromise = null;
		this._authorizerCacheTimestamp = null;

		const requestInterceptor = RequestInterceptor.fromDelegate(async (options, endpoint) => {
			try {
				const token = await this._jwtProvider.getToken();

				options.headers = options.headers || {};
				options.headers.Authorization = `Bearer ${token}`;

				return options;
			} catch {
				throw FailureReason.forRequest({ endpoint })
					.addItem(FailureType.REQUEST_IDENTITY_FAILURE)
					.format();
			}
		});

		const protocolType = Enum.fromCode(ProtocolType, protocol.toUpperCase());

		this._userReadEndpoint = EndpointBuilder.for('read-user', 'read user data')
			.withVerb(VerbType.GET)
			.withProtocol(protocolType)
			.withHost(host)
			.withPort(port)
			.withPathBuilder((pb) => {
				pb.withLiteralParameter('version', 'v1')
					.withLiteralParameter('users', 'users');
			})
			.withRequestInterceptor(requestInterceptor)
			.withResponseInterceptor(ResponseInterceptor.DATA)
			.withErrorInterceptor(ErrorInterceptor.GENERAL)
			.endpoint;

		this._authorizeEndpoint = EndpointBuilder.for('authorize-operation', 'authorize operation for user')
			.withVerb(VerbType.POST)
			.withProtocol(protocolType)
			.withHost(host)
			.withPort(port)
			.withPathBuilder((pb) => {
				pb.withLiteralParameter('version', 'v1')
					.withLiteralParameter('authorizations', 'authorizations');
			})
			.withBody()
			.withRequestInterceptor(requestInterceptor)
			.withResponseInterceptor(ResponseInterceptor.DATA)
			.withErrorInterceptor(ErrorInterceptor.GENERAL)
			.endpoint;

		this._operationsReadEndpoint = EndpointBuilder.for('read-operations', 'get list of operations for a product')
			.withVerb(VerbType.GET)
			.withProtocol(protocolType)
			.withHost(host)
			.withPort(port)
			.withPathBuilder((pb) => {
				pb.withLiteralParameter('version', 'v1')
					.withLiteralParameter('operations', 'operations')
					.withVariableParameter('product', 'product', 'product', false);
			})
			.withResponseInterceptor(ResponseInterceptor.DATA)
			.withErrorInterceptor(ErrorInterceptor.GENERAL)
			.endpoint;

		this._metadataReadEndpoint = EndpointBuilder.for('read-service-metadata', 'check version of entitlements service')
			.withVerb(VerbType.GET)
			.withProtocol(protocolType)
			.withHost(host)
			.withPort(port)
			.withPathBuilder((pb) =>
				pb.withLiteralParameter('version', 'v1')
					.withLiteralParameter('service', 'service')
					.withLiteralParameter('version', 'version')
			)
			.withResponseInterceptor(ResponseInterceptor.DATA)
			.withErrorInterceptor(ErrorInterceptor.GENERAL)
			.endpoint;
	}

	/**
	 * A description of the environment (e.g. development, production, etc).
	 *
	 * @public
	 * @return {String}
	 */
	get environment() {
		return this._environment;
	}

	/**
	 * Attempts to establish a connection to the backend. This function should be invoked
	 * immediately following instantiation. Once the resulting promise resolves, a
	 * connection has been established and other instance methods can be used.
	 *
	 * @public
	 * @async
	 * @param {JwtProvider} jwtProvider
	 * @param {Boolean=} eager
	 * @returns {Promise<EntitlementsGateway>}
	 */
	async connect(jwtProvider, eager) {
		assert.argumentIsRequired(jwtProvider, 'jwtProvider', JwtProvider, 'JwtProvider');
		assert.argumentIsOptional(eager, 'eager', Boolean);

		if (this._startPromise === null) {
			this._startPromise = (async () => {
				try {
					this._started = true;
					this._jwtProvider = jwtProvider;

					if (eager) {
						await getAuthorizer.call(this);
					}

					return this;
				} catch (error) {
					this._started = false;
					this._startPromise = null;
					this._jwtProvider = null;

					throw error;
				}
			})();
		}

		return this._startPromise;
	}

	/**
	 * Returns an authorization to perform on operation for a specific product.
	 *
	 * @public
	 * @async
	 * @param {String} operation
	 * @param {Object=} data
	 * @returns {Promise<Boolean>}
	 */
	async authorize(operation, data) {
		assert.argumentIsRequired(operation, 'operation', String);
		assert.argumentIsOptional(data, 'data', Object);

		checkStart.call(this);

		const authorizer = await getAuthorizer.call(this);
		let result = authorizer.authorize(operation, data || { });

		if (result === null) {
			const payload = { operation };

			if (data) {
				payload.data = data;
			}

			result = await Gateway.invoke(this._authorizeEndpoint, payload);
		}

		if (this._authorizationObserver !== null) {
			this._authorizationObserver(result.request, result.response);
		}

		return result.response.authorized || false;
	}

	/**
	 * Assigns the authorization observer.
	 *
	 * @public
	 * @param {Callbacks.AuthorizationObserver} authorizationObserver
	 */
	registerAuthorizationObserver(authorizationObserver) {
		assert.argumentIsRequired(authorizationObserver, 'authorizationObserver', Function);

		if (this._authorizationObserver) {
			throw new Error('An authorization observer has already been bound');
		}

		this._authorizationObserver = authorizationObserver;
	}

	/**
	 * Retrieves user data, including roles and permissions.
	 *
	 * @public
	 * @async
	 * @returns {Promise<Schema.User>}
	 */
	async readUser() {
		checkStart.call(this);

		return Gateway.invoke(this._userReadEndpoint);
	}

	/**
	 * Retrieves all possible operation for a given product.
	 *
	 * @public
	 * @async
	 * @param {String=} product
	 * @returns {Promise<Schema.Operation>}
	 */
	async readOperations(product) {
		assert.argumentIsOptional(product, 'product', String);

		checkStart.call(this);

		const payload = { };

		payload.product = product || '*';

		return Gateway.invoke(this._operationsReadEndpoint, payload);
	}

	/**
	 * Retrieves information regarding the remote service (e.g. version number, current user identifier, etc).
	 *
	 * @public
	 * @async
	 * @returns {Promise<Schema.EntitlementServiceInfo>}
	 */
	async readServiceMetadata() {
		checkStart.call(this);

		return Gateway.invoke(this._metadataReadEndpoint);
	}

	/**
	 * Creates and starts a new {@link EntitlementsGateway} for use in the private development environment.
	 *
	 * @public
	 * @static
	 * @async
	 * @param {JwtProvider} jwtProvider
	 * @param {Callbacks.AuthorizationObserver=} authorizationObserver
	 * @param {Boolean=} eager
	 * @returns {Promise<EntitlementsGateway>}
	 */
	static async forDevelopment(jwtProvider, authorizationObserver, eager) {
		return start(new EntitlementsGateway(REST_API_SECURE_PROTOCOL, Configuration.developmentHost, REST_API_SECURE_PORT, 'development'), jwtProvider, authorizationObserver, eager);
	}

	/**
	 * Creates and starts a new {@link EntitlementsGateway} for use in the private staging environment.
	 *
	 * @public
	 * @static
	 * @async
	 * @param {JwtProvider} jwtProvider
	 * @param {Callbacks.AuthorizationObserver=} authorizationObserver
	 * @param {Boolean=} eager
	 * @returns {Promise<EntitlementsGateway>}
	 */
	static async forStaging(jwtProvider, authorizationObserver, eager) {
		return start(new EntitlementsGateway(REST_API_SECURE_PROTOCOL, Configuration.stagingHost, REST_API_SECURE_PORT, 'staging'), jwtProvider, authorizationObserver, eager);
	}

	/**
	 * Creates and starts a new {@link EntitlementsGateway} for use in the public production environment.
	 *
	 * @public
	 * @static
	 * @async
	 * @param {JwtProvider} jwtProvider
	 * @param {Callbacks.AuthorizationObserver=} authorizationObserver
	 * @param {Boolean=} eager
	 * @returns {Promise<EntitlementsGateway>}
	 */
	static async forProduction(jwtProvider, authorizationObserver, eager) {
		return start(new EntitlementsGateway(REST_API_SECURE_PROTOCOL, Configuration.productionHost, REST_API_SECURE_PORT, 'production'), jwtProvider, authorizationObserver, eager);
	}

	/**
	 * Creates and starts a new {@link EntitlementsGateway} for use in the private admin environment.
	 *
	 * @public
	 * @static
	 * @async
	 * @param {JwtProvider} jwtProvider
	 * @param {Callbacks.AuthorizationObserver=} authorizationObserver
	 * @param {Boolean=} eager
	 * @returns {Promise<EntitlementsGateway>}
	 */
	static async forAdmin(jwtProvider, authorizationObserver, eager) {
		return start(new EntitlementsGateway(REST_API_SECURE_PROTOCOL, Configuration.adminHost, REST_API_SECURE_PORT, 'admin'), jwtProvider, authorizationObserver, eager);
	}

	_onDispose() {
		return;
	}

	toString() {
		return '[EntitlementsGateway]';
	}
}

async function start(gateway, jwtProvider, authorizationObserver, eager) {
	await gateway.connect(jwtProvider, eager);

	if (authorizationObserver) {
		gateway.registerAuthorizationObserver(authorizationObserver);
	}

	return gateway;
}

function checkStart() {
	if (this.getIsDisposed()) {
		throw new Error('Unable to use gateway, the gateway has been disposed.');
	}

	if (!this._started) {
		throw new Error('Unable to use gateway, the gateway has not started.');
	}
}

function getTimestamp() {
	const now = new Date();

	return now.getTime();
}

function getAuthorizer() {
	if (this._authorizerCachePromise === null || this._authorizerCacheTimestamp === null || getTimestamp() > this._authorizerCacheTimestamp + REFRESH_INTERVAL_MILLISECONDS) {
		this._authorizerCachePromise = (async () => {
			const [ user, operations ] = await Promise.all([ this.readUser(), this.readOperations() ]);
			this._authorizerCacheTimestamp = getTimestamp();

			return new Authorizer(user, operations);
		})();
	}

	return this._authorizerCachePromise;
}

class Authorizer {
	constructor(user, operations) {
		this._user = user;
		this._operations = operations;
	}

	authorize(operation, data) {
		const request = { };

		request.user = { };
		request.user.user = this._user.user;
		request.user.context = this._user.context;
		request.user.roles = this._user.roles.map(r => r.role);

		const o = this._operations.find(o => o.operation === operation);

		if (!o) {
			return null;
		}

		request.operation = { };
		request.operation.operation = o.operation;
		request.operation.product = o.product;
		request.operation.restrictions = o.restrictions;

		request.data = data;

		const result = { };

		result.request = request;
		result.response = { };

		const permissions = this._user.roles.reduce((accumulator, role) => {
			role.permissions.forEach((permission) => {
				if (permission.operation.operation === operation) {
					accumulator.push(permission);
				}
			});

			return accumulator;
		}, [ ]);

		if (permissions.length === 0) {
			result.response.authorized = false;
			result.response.advice = [ ];

			return result;
		}

		const permissionsForRate = permissions.filter(p => p.restrictions.some(r => r.type === 'RATE_LIMITED'));

		if (permissions.length === permissionsForRate.length) {
			return null;
		}

		const permissionsForCount = permissions.filter(p => p.restrictions.some(r => r.type === 'COUNT_LIMITED'));

		if (permissions.length === permissionsForCount.length) {
			const restrictions = permissionsForCount.reduce((accumulator, permission) => {
				return accumulator.concat(permission.restrictions.filter(r => r.type === 'COUNT_LIMITED'));
			}, [ ]);

			restrictions.sort((a, b) => {
				return b.count - a.count;
			});

			const restriction = restrictions[0];

			let additional;

			if (is.number(data.count)) {
				additional = { actual: data.count };
			} else {
				additional = null;
			}

			result.response.authorized = is.number(data.count) && restriction.count >= data.count;

			const advice = { };

			advice.restriction = restriction;
			advice.restricted = !result.response.authorized;

			if (additional !== null) {
				advice.additional = additional;
			}

			result.response.advice = [ advice ];

			return result;
		} else {
			result.response.authorized = true;
			result.response.advice = [ ];

			return result;
		}
	}
}
