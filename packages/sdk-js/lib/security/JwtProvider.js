import * as assert from '@barchart/common-js/lang/assert.js';
import Disposable from '@barchart/common-js/lang/Disposable.js';
import * as is from '@barchart/common-js/lang/is.js';
import * as random from '@barchart/common-js/lang/random.js';
import Scheduler from '@barchart/common-js/timing/Scheduler.js';

import FailureReason from '@barchart/common-js/api/failures/FailureReason.js';
import FailureType from '@barchart/common-js/api/failures/FailureType.js';

import EndpointBuilder from '@barchart/common-js/api/http/builders/EndpointBuilder.js';
import Gateway from '@barchart/common-js/api/http/Gateway.js';
import ProtocolType from '@barchart/common-js/api/http/definitions/ProtocolType.js';
import ResponseInterceptor from '@barchart/common-js/api/http/interceptors/ResponseInterceptor.js';
import VerbType from '@barchart/common-js/api/http/definitions/VerbType.js';

import Configuration from '../common/Configuration.js';

const DEFAULT_REFRESH_INTERVAL_MILLISECONDS = 5 * 60 * 1000;

/**
 * Generates and caches a signed token (using a delegate). The cached token
 * is refreshed periodically.
 *
 * @public
 * @exported
 * @param {Callbacks.JwtTokenGenerator} tokenGenerator - An anonymous function which returns a signed JWT token.
 * @param {Number=} refreshInterval - The number of milliseconds which must pass before a new JWT token is generated. A zero value means the token should never be refreshed. A null or undefined value means the token is not cached.
 * @param {Boolean=} anonymousSupport - If true, an anonymous user will be used (if the token generator fails)
 * @param {String=} anonymousContext - The context for an anonymous user.
 */
export default class JwtProvider extends Disposable {
	#tokenGenerator;

	#tokenPromise;

	#refreshTimestamp;
	#refreshPending;
	#refreshInterval;
	#refreshJitter;

	#anonymousSupport;
	#anonymousContext;

	#scheduler;

	constructor(tokenGenerator, refreshInterval, anonymousSupport, anonymousContext) {
		super();

		assert.argumentIsRequired(tokenGenerator, 'tokenGenerator', Function);
		assert.argumentIsOptional(refreshInterval, 'refreshInterval', Number);
		assert.argumentIsOptional(anonymousSupport, 'anonymousSupport', Boolean);
		assert.argumentIsOptional(anonymousContext, 'anonymousContext', String);

		this.#tokenGenerator = tokenGenerator;

		this.#tokenPromise = null;

		this.#refreshTimestamp = null;
		this.#refreshPending = false;

		if (is.number(refreshInterval)) {
			this.#refreshInterval = Math.max(refreshInterval || 0, 0);
			this.#refreshJitter = random.range(0, Math.floor(this.#refreshInterval / 10));
		} else {
			this.#refreshInterval = null;
			this.#refreshJitter = null;
		}

		this.#anonymousSupport = anonymousSupport || false;
		this.#anonymousContext = anonymousContext || null;

		this.#scheduler = new Scheduler();
	}

	/**
	 * Reads the current token, refreshing if necessary.
	 *
	 * @public
	 * @async
	 * @returns {Promise<String>}
	 */
	async getToken() {
		if (this.#refreshPending) {
			return this.#tokenPromise;
		}

		if (this.#tokenPromise === null || this.#refreshInterval === null || (this.#refreshInterval > 0 && getTime() > (this.#refreshTimestamp + this.#refreshInterval + this.#refreshJitter))) {
			this.#refreshPending = true;
			this.#tokenPromise = this.#refreshToken();
		}

		return this.#tokenPromise;
	}

	/**
	 * A factory for {@link JwtProvider} which is an alternative to the constructor.
	 *
	 * @public
	 * @static
	 * @param {Callbacks.JwtTokenGenerator} tokenGenerator - An anonymous function which returns a signed JWT token.
	 * @param {Number=} refreshInterval - The number of milliseconds which must pass before a new JWT token is generated. A zero value means the token should never be refreshed. A null or undefined value means the token is not cached.
	 * @param {Boolean=} anonymousSupport
	 * @param {String=} anonymousContext
	 * @returns {JwtProvider}
	 */
	static fromTokenGenerator(tokenGenerator, refreshInterval, anonymousSupport, anonymousContext) {
		return new JwtProvider(tokenGenerator, refreshInterval, anonymousSupport, anonymousContext);
	}

	/**
	 * Builds a {@link JwtProvider} which will generate tokens impersonating the specified
	 * user. The "development" environment is for Barchart use only and access is restricted
	 * to Barchart's internal network.
	 *
	 * @public
	 * @static
	 * @param {String} userId - The user identifier to impersonate.
	 * @param {String} contextId - The context identifier of the user to impersonate.
	 * @param {String=} permissions - The desired permission level.
	 * @returns {JwtProvider}
	 */
	static forDevelopment(userId, contextId, permissions) {
		return JwtProvider.#getJwtProviderForImpersonation(Configuration.getJwtImpersonationHost, 'dev', userId, contextId, permissions);
	}

	/**
	 * Builds a {@link JwtProvider} which will generate tokens impersonating the specified
	 * user. The "admin" environment is for Barchart use only and access is restricted
	 * to Barchart's internal network.
	 *
	 * @public
	 * @static
	 * @param {String} userId - The user identifier to impersonate.
	 * @param {String} contextId - The context identifier of the user to impersonate.
	 * @param {String=} permissions - The desired permission level.
	 * @returns {JwtProvider}
	 */
	static forAdmin(userId, contextId, permissions) {
		return JwtProvider.#getJwtProviderForImpersonation(Configuration.getJwtImpersonationHost, 'admin', userId, contextId, permissions);
	}

	_onDispose() {
		this.#scheduler.dispose();
		this.#scheduler = null;
	}

	toString() {
		return '[JwtProvider]';
	}

	async #refreshToken() {
		const generateToken = async () => {
			try {
				return await this.#tokenGenerator();
			} catch (error) {
				if (this.#anonymousSupport && error instanceof FailureReason && (error.hasFailureType(FailureType.REQUEST_IDENTITY_FAILURE) || error.hasFailureType(FailureType.REQUEST_AUTHORIZATION_FAILURE)) && this.#anonymousContext) {
					return `anonymous-${this.#anonymousContext}`;
				}

				throw error;
			}
		};

		try {
			const token = await this.#scheduler.backoff(generateToken, 100, 'Read JWT token', 3);
			this.#refreshTimestamp = getTime();

			return token;
		} catch (error) {
			this.#tokenPromise = null;
			this.#refreshTimestamp = null;

			throw error;
		} finally {
			this.#refreshPending = false;
		}
	}

	static #getJwtProviderForImpersonation(host, environment, userId, contextId, permissions) {
		assert.argumentIsRequired(host, 'host', String);
		assert.argumentIsRequired(environment, 'environment', String);
		assert.argumentIsRequired(userId, 'userId', String);
		assert.argumentIsRequired(contextId, 'contextId', String);
		assert.argumentIsOptional(permissions, 'permissions', String);

		const tokenEndpoint = EndpointBuilder.for('generate-impersonation-jwt-for-test', 'generate JWT token for test environment')
			.withVerb(VerbType.POST)
			.withProtocol(ProtocolType.HTTPS)
			.withHost(host)
			.withPathBuilder((pb) =>
				pb.withLiteralParameter('version', 'v1')
					.withLiteralParameter('tokens', 'tokens')
					.withLiteralParameter('impersonate', 'impersonate')
					.withLiteralParameter('service', 'entitlements')
					.withLiteralParameter('environment', environment)
			)
			.withBody()
			.withResponseInterceptor(ResponseInterceptor.DATA)
			.endpoint;

		const payload = { };

		payload.userId = userId;
		payload.contextId = contextId;

		if (permissions) {
			payload.permissions = permissions;
		}

		return new JwtProvider(() => Gateway.invoke(tokenEndpoint, payload), DEFAULT_REFRESH_INTERVAL_MILLISECONDS);
	}
}

function getTime() {
	return (new Date()).getTime();
}
