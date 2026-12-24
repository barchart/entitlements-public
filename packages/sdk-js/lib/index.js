import metadata from '../package.json' with { type: 'json' };

import Configuration from './common/Configuration.js';
import EntitlementsGateway from './gateway/EntitlementsGateway.js';
import JwtProvider from './security/JwtProvider.js';

const version = metadata.version;

export { Configuration, EntitlementsGateway, JwtProvider, version };
