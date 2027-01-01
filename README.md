# cf-access-jvm

Verify Cloudflare Access JWTs on the JVM. Kotlin, works from Java.

When Cloudflare Access sits in front of your app, every request it lets through carries a signed token in the
`Cf-Access-Jwt-Assertion` header (and a `CF_Authorization` cookie for browsers). Checking that token at the
origin means a request that reaches the app some other way, like a second tunnel, a misconfigured hostname or
a local process, is still refused.

What it checks:

- RS256 only (no `none`, no HMAC)
- signature against your team's keys from `https://<team>.cloudflareaccess.com/cdn-cgi/access/certs`
- `iss` is your team domain, `aud` has your application's AUD tag
- `exp` (required) and `nbf`, with 60s clock skew by default

Keys are cached for an hour. An unknown `kid` (Cloudflare rotated keys) triggers a refetch, at most once every
30 seconds, so junk tokens can't flood Cloudflare with requests. If a refetch fails the cached keys keep working
for up to 24 hours (`maxStale`), then tokens are refused until a fetch succeeds.

Not affiliated with Cloudflare.

## Modules

| Artifact | What |
|---|---|
| `io.github.happyx94:cf-access-jvm` | the verifier, depends only on nimbus-jose-jwt and kotlin-stdlib |
| `io.github.happyx94:cf-access-jvm-ktor` | Ktor 3 authentication provider |
| `io.github.happyx94:cf-access-jvm-servlet` | Jakarta Servlet 6 filter (Tomcat 10.1+, Jetty 12, Spring Boot 3) |

JDK 17+. Not on Maven Central yet; the first release is coming soon.

```kotlin
dependencies {
    implementation("io.github.happyx94:cf-access-jvm:0.1.0")
}
```

## Core

Get the AUD tag from the Access application's overview page. The team domain is the one shown in Zero Trust
settings; tokens must have `iss` = `https://<team domain>`.

```kotlin
// request and respond stand for your framework's objects
val verifier = CfAccessVerifier.builder("myteam.cloudflareaccess.com")
    .audience("4714c1358e65fe4b408ad6d432a5f878f08194bdb4752441fd56faefa9b2b6f2")
    .build()

val token = CfAccessTokens.fromHeaders(
    request.header("Cf-Access-Jwt-Assertion"),
    request.header("Cookie"),
)
try {
    val who = verifier.verify(token)
    println(who.email ?: who.commonName) // commonName is the client ID for service tokens
} catch (e: CfAccessException) {
    // e.reason: MISSING, EXPIRED, AUDIENCE, SIGNATURE, UNKNOWN_KEY, ...
    respond(403)
}
```

Build one verifier per application and share it. It is thread safe. `verifyOrNull` returns null instead of
throwing. Call `refreshKeys()` at startup if you want a wrong team domain to fail fast.

Java:

```java
CfAccessVerifier verifier = CfAccessVerifier.builder("myteam.cloudflareaccess.com")
    .audience(System.getenv("CF_ACCESS_AUD"))
    .build();
CfAccessIdentity who = verifier.verify(token);
```

Options on the builder: `clockSkew`, `keysTtl`, `minRefetchInterval` (min 1s), `maxStale`, `certsUrl` (https only,
except loopback), `fetcher` (plug in your own
HTTP client or proxy), `clock`, `maxTokenLength`.

## Ktor

```kotlin
install(Authentication) {
    cfAccess {
        verifier = CfAccessVerifier.builder("myteam.cloudflareaccess.com").audience(aud).build()
        // optional
        validate { id -> id.takeIf { it.email?.endsWith("@example.com", ignoreCase = true) == true } }
        onDenied { call, error -> call.respond(HttpStatusCode.Forbidden) }
    }
}
routing {
    authenticate {
        get("/") { call.respondText("hi ${call.cfAccessIdentity!!.name}") }
    }
}
```

Refused requests get a 403. Verification runs on `Dispatchers.IO`, since a key fetch is a blocking call.
Works with `authenticate(optional = true)` too.

## Servlet

```kotlin
val filter = CfAccessFilter(verifier)
// Spring Boot
@Bean fun cfAccess() = FilterRegistrationBean(CfAccessFilter(verifier)).apply { addUrlPatterns("/*") }
```

Or in `web.xml`:

```xml
<filter>
  <filter-name>cf-access</filter-name>
  <filter-class>io.github.happyx94.cfaccess.servlet.CfAccessFilter</filter-class>
  <init-param><param-name>teamDomain</param-name><param-value>myteam.cloudflareaccess.com</param-value></init-param>
  <init-param><param-name>audience</param-name><param-value>your-aud-tag</param-value></init-param>
</filter>
```

Requests that pass get `getUserPrincipal()` and `getRemoteUser()` set to the email (or service token client ID),
and the full identity in `CfAccessFilter.identity(request)`. Others get a 403. Subclass and override
`onDenied` to change that.

## Why nimbus-jose-jwt

It has no required runtime dependencies, gets regular security releases, and is often already on the classpath
(Spring Security's resource server uses it). The key cache and claim checks are in this library so their
behavior is easy to read and test.

## License

Apache-2.0
