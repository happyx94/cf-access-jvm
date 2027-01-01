# Security policy

Report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/happyx94/cf-access-jvm/security/advisories/new). Don't open a
public issue.

In scope: any token that should be refused but passes (signature, algorithm, iss, aud, exp/nbf handling), key cache
poisoning, ways to make the verifier flood the certs endpoint, and tokens or claims leaking into logs or error
responses.

Only the latest release gets fixes.
