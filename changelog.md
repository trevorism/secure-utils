## 8.0.1

Align dependencies with Micronaut platform 5.2.11, so services that use the platform resolve one version of each:
slf4j-api 2.0.18 (the platform's version) and gson 2.15.0. Built with Gradle 9.9.4.

## 8.0.0

Trust only the published key set (M4). Breaking: tokens signed with the former shared HS512 key are refused.

- Removed `signingKey`, `ClaimsProvider.getClaims(token, signingKey)`, `TokenVerifier.acceptsLegacyTokens()`, and the
  `TokenVerifier` constructor's legacy key parameter. A token without a `kid` is refused.
- `TokenVerifier.create` preloads the key set in the background. Request threads never fetch it themselves: on App Engine
  they share one Netty event loop thread per instance, so a fetch on a request thread stalled every request on the instance.
- While usable keys are held, lookups never wait; expired keys and unknown `kid`s trigger one background load at most once a
  minute.
- With no usable keys (cold start, or keys over an hour stale), a lookup starts or joins the background load and waits at most
  one second for it, and loads are retried every 5 seconds instead of every minute, so an instance idle for over an hour no
  longer refuses tokens for up to a minute after one failed fetch.
- A key set with no RS256 signing keys counts as a failed load, and failed loads are logged through SLF4J.
- Added `hasUsableKeys()` to `TokenVerifier` and `JwksKeyCache`.

## 7.2.0

Verify RS256 tokens against auth's published key set (`TokenVerifier`, `JwksKeyCache`, `HttpJwksSource`). HS512 tokens
without a `kid` are still accepted while `signingKey` is configured.

## 7.1.0

Add `allowTenant` to `@Secure`. A route that requires `system` or `admin` sets it to accept tokens that carry a tenant claim.

## 7.0.0

Updated jjwt to latest version and migrate to java 25.

## 6.0.0

Updated jjwt to latest version. Add permission support for (c)reate, (r)ead, (u)pdate, (d)elete, and (e)xecute.

## 5.1.0

Added tenant support

## 5.0.0

Removed jersey specific functionality. This is the base security library for Trevorism.

## 4.0.0

Added lazy loading of security keys. 

## 3.5.0

Initial release stored on Github packages.