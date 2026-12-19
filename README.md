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

## How to Build
`gradle clean build`

## How to release
`gradle publishRelease`