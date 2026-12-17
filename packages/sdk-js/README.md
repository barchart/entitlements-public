# @barchart/entitlements-client-js

### Overview

This **JavaScript SDK** connects your application to the Barchart Entitlement Service.

### Integration

#### Authentication

Authentication is handled with [JWT](https://en.wikipedia.org/wiki/JSON_Web_Token). Construct a [`JwtProvider`](./lib/security/JwtProvider.js) instance which generates tokens for the current user.

#### Extensions

You can supply an "observer" function which will be notified each time ```EntitlementsGateway.authorize``` is called. This could be used to trigger common UI components. Here is an example:

```js
const myAuthorizationObserver = (request, response) => {
	console.log(JSON.stringify(request, null, 2));
	console.log(JSON.stringify(response, null, 2));
};
```

#### Setup

```js
import { EntitlementsGateway, JwtProvider } from '@barchart/entitlements-client-js';
```

Or import the classes from their subpaths:

```js
import EntitlementsGateway from '@barchart/entitlements-client-js/gateway/EntitlementsGateway.js';
import JwtProvider from '@barchart/entitlements-client-js/security/JwtProvider.js';
```

Build an instance of the ```EntitlementsGateway``` from an async function.

```js
const myJwtProvider = JwtProvider.forDevelopment('00000000', 'BARCHART');
const myEntitlementsGateway = await EntitlementsGateway.forDevelopment(myJwtProvider, myAuthorizationObserver);
```

#### Authorization

Each time a restricted operation is attempted, invoke the ```EntitlementsGateway.authorize``` function. This will asynchronously return a ```Boolean``` value, indicating if the referenced operation should be permitted.

```js
const authorized = await myEntitlementsGateway.authorize('some.operation');

if (authorized) {
	doSomeOperation();
}
```

### Examples

A simple Node.js script can be found in the `examples/node` directory. Review and execute as follows:

```shell
> node ./examples/node/example.js
```
