 # Secure Utils
![Build](https://github.com/trevorism/secure-utils/actions/workflows/build.yml/badge.svg)
![GitHub last commit](https://img.shields.io/github/last-commit/trevorism/secure-utils)
![GitHub language count](https://img.shields.io/github/languages/count/trevorism/secure-utils)
![GitHub top language](https://img.shields.io/github/languages/top/trevorism/secure-utils)

Secure Utils is the security jar for [trevorism.com](https://trevorism.com)

Latest [Version](https://github.com/trevorism/secure-utils/releases/latest)

## How to Use 
* Add an `@Secure` annotation to controller methods.

```
@Secure(Roles.USER) //Bearer token authorization for users 
@Secure(Roles.ADMIN) //Bearer token authorization for admin users
@Secure(Roles.SYSTEM) //Bearer token authorization for platform apps. Tokens that carry a tenant claim are refused.
//Allows internal tokens made specifically for this audience. The token must have Create permissions.
@Secure(value = Roles.USER, authorizeAudience = true, allowInternal = true, permissions = "C") 
//Also accepts tokens that carry a tenant claim: a tenant app's token, or an internal token minted for a tenant.
//The route must limit itself to that tenant.
@Secure(value = Roles.SYSTEM, allowInternal = true, allowTenant = true)
```

## Verifying tokens
`TokenVerifier` checks RS256 access tokens against the keys auth publishes at `/.well-known/jwks.json`.

```
TokenVerifier verifier = TokenVerifier.create(new ClasspathBasedPropertiesProvider());
ClaimProperties claims = verifier.verify(bearerToken);
```

| Property | Effect |
|---|---|
| `jwksUrl` | Key set to trust. Defaults to `https://auth.trevorism.com/.well-known/jwks.json` |

A token is refused unless it is at most 8 KB, has `alg` RS256, `typ` `at+jwt`, and a `kid` in the published set, carries no
`jku`, `jwk`, `x5u`, `x5c`, `crit`, or `zip` header, has issuer `https://trevorism.com`, carries `exp`, `iat`, `aud`, and `role`,
was not issued in the future, and lives at most two hours. Clock skew is 60 seconds. If a published key carries a `tenant` member,
the token's `tenant` claim must match it.

`create` starts loading the key set in the background, so it is usually ready before the first token arrives. Request threads
never fetch the key set themselves, which matters on App Engine, where requests share one Netty event loop thread per instance.
While usable keys are held, lookups never wait: once keys are 10 minutes old, or a token names an unknown `kid`, one background
load runs, at most once a minute. If auth cannot be reached, the last key set is used for up to an hour. With no usable keys, a
lookup starts or joins the background load and waits at most one second for it; loads are retried at most every 5 seconds, and
tokens are refused until one succeeds. Failed loads are logged as warnings. `hasUsableKeys()` reports whether tokens can
currently be verified.

## How to Build
`gradle clean build`

## How to release
`gradle publishRelease`