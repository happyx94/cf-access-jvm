# Changelog

## Unreleased

- First version: `CfAccessVerifier` (JWKS cache with rotation and rate-limited refetch, RS256, iss, aud,
  exp/nbf with clock skew), `CfAccessTokens` (header or `CF_Authorization` cookie), Ktor 3 `cfAccess`
  authentication provider, Jakarta Servlet `CfAccessFilter`.
