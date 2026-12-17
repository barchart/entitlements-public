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
	constructor(tokenGenerator, refreshInterval, anonymousSupport, anonymousContext) {
		super();

		assert.argumentIsRequired(tokenGenerator, 'tokenGenerator', Function);
		assert.argumentIsOptional(refreshInterval, 'refreshInterval', Number);
		assert.argumentIsOptional(anonymousSupport, 'anonymousSupport', Boolean);
		assert.argumentIsOptional(anonymousContext, 'anonymousContext', String);

		this._tokenGenerator = tokenGenerator;

		this._tokenPromise = null;

		this._refreshTimestamp = null;
		this._refreshPending = false;

		if (is.number(refreshInterval)) {
			this._refreshInterval = Math.max(refreshInterval || 0, 0);
			this._refreshJitter = random.range(0, Math.floor(this._refreshInterval / 10));
		} else {
			this._refreshInterval = null;
			this._refreshJitter = null;
		}

		this._anonymousSupport = anonymousSupport || false;
		this._anonymousContext = anonymousContext || null;

		this._scheduler = new Scheduler();
	}

	/**
	 * Reads the current token, refreshing if necessary.
	 *
	 * @public
	 * @async
	 * @returns {Promise<String>}
	 */
	async getToken() {
		if (this._refreshPending) {
			return this._tokenPromise;
		}

		if (this._tokenPromise === null || this._refreshInterval === null || (this._refreshInterval > 0 && getTime() > (this._refreshTimestamp + this._refreshInterval + this._refreshJitter))) {
			this._refreshPending = true;
			this._tokenPromise = refreshToken.call(this);
		}

		return this._tokenPromise;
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
		return getJwtProviderForImpersonation(Configuration.getJwtImpersonationHost, 'dev', userId, contextId, permissions);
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
		return getJwtProviderForImpersonation(Configuration.getJwtImpersonationHost, 'admin', userId, contextId, permissions);
	}

	_onDispose() {
		this._scheduler.dispose();
		this._scheduler = null;
	}

	toString() {
		return '[JwtProvider]';
	}
}

async function refreshToken() {
	const generateToken = async () => {
		try {
			return await this._tokenGenerator();
		} catch (error) {
			if (this._anonymousSupport && error instanceof FailureReason && (error.hasFailureType(FailureType.REQUEST_IDENTITY_FAILURE) || error.hasFailureType(FailureType.REQUEST_AUTHORIZATION_FAILURE)) && this._anonymousContext) {
				return `anonymous-${this._anonymousContext}`;
			}

			throw error;
		}
	};

	try {
		const token = await this._scheduler.backoff(generateToken, 100, 'Read JWT token', 3);
		this._refreshTimestamp = getTime();

		return token;
	} catch (error) {
		this._tokenPromise = null;
		this._refreshTimestamp = null;

		throw error;
	} finally {
		this._refreshPending = false;
	}
}

function getJwtProviderForImpersonation(host, environment, userId, contextId, permissions) {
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

function getTime() {
	return (new Date()).getTime();
}
