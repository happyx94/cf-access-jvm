package io.github.happyx94.cfaccess

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.MACSigner
import com.nimbusds.jose.util.Base64URL
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.IOException
import java.net.URI
import java.time.Duration
import java.time.Instant
import java.util.Date

class CfAccessVerifierTest {
    private val start = Instant.parse("2027-01-01T12:00:00Z")
    private val clock = MutableClock(start)
    private val key1 = rsaKey("key-1")
    private val key2 = rsaKey("key-2")
    private val fetcher = FakeFetcher(jwks(key1))

    private fun verifier(configure: CfAccessVerifier.Builder.() -> Unit = {}) =
        CfAccessVerifier.builder(TEAM).audience(AUD).fetcher(fetcher).clock(clock).apply(configure).build()

    private fun reasonOf(block: () -> Unit): CfAccessException.Reason =
        assertThrows<CfAccessException> { block() }.reason

    @Test
    fun `valid token gives the identity`() {
        val id = verifier().verify(sign(key1, start))
        assertEquals("someone@example.com", id.email)
        assertEquals("someone@example.com", id.name)
        assertEquals("7335d417-61da-459d-899c-0a01c76a2f94", id.subject)
        assertEquals("app", id.type)
        assertEquals("US", id.country)
        assertEquals(listOf(AUD), id.audience)
        assertEquals(start.plusSeconds(3600), id.expiresAt)
        assertFalse(id.isServiceToken)
        assertEquals(URI.create("$ISS/cdn-cgi/access/certs"), fetcher.lastUrl)
    }

    @Test
    fun `service token identity`() {
        val token = sign(key1, start, email = null, extra = mapOf("common_name" to "abc123.access"))
        val id = verifier().verify(token)
        assertTrue(id.isServiceToken)
        assertNull(id.email)
        assertEquals("abc123.access", id.name)
    }

    @Test
    fun `expired token is refused`() {
        val token = sign(key1, start.minusSeconds(7200), exp = start.minusSeconds(120))
        assertEquals(CfAccessException.Reason.EXPIRED, reasonOf { verifier().verify(token) })
    }

    @Test
    fun `expiry inside the clock skew passes`() {
        val token = sign(key1, start.minusSeconds(3600), exp = start.minusSeconds(30))
        verifier { clockSkew(Duration.ofSeconds(60)) }.verify(token)
        assertEquals(CfAccessException.Reason.EXPIRED, reasonOf { verifier { clockSkew(Duration.ZERO) }.verify(token) })
    }

    @Test
    fun `missing exp is refused`() {
        val token = sign(key1, start, exp = null)
        assertEquals(CfAccessException.Reason.MALFORMED, reasonOf { verifier().verify(token) })
    }

    @Test
    fun `nbf in the future is refused`() {
        val token = sign(key1, start, nbf = start.plusSeconds(600))
        assertEquals(CfAccessException.Reason.NOT_YET_VALID, reasonOf { verifier().verify(token) })
    }

    @Test
    fun `wrong audience is refused`() {
        val token = sign(key1, start, aud = listOf("someone-elses-app"))
        assertEquals(CfAccessException.Reason.AUDIENCE, reasonOf { verifier().verify(token) })
    }

    @Test
    fun `any configured audience matches`() {
        val token = sign(key1, start, aud = listOf("other-app"))
        verifier { audience("other-app") }.verify(token)
    }

    @Test
    fun `wrong issuer is refused`() {
        val token = sign(key1, start, iss = "https://evil.cloudflareaccess.com")
        assertEquals(CfAccessException.Reason.ISSUER, reasonOf { verifier().verify(token) })
    }

    @Test
    fun `bad signature is refused`() {
        // Signed by a different key that claims key-1's kid.
        val forged = sign(rsaKey("key-1"), start)
        assertEquals(CfAccessException.Reason.SIGNATURE, reasonOf { verifier().verify(forged) })
    }

    @Test
    fun `tampered payload is refused`() {
        val parts = sign(key1, start).split('.')
        val payload = JWTClaimsSet.parse(Base64URL(parts[1]).decodeToString()).toJSONObject()
        payload["email"] = "admin@example.com"
        val tampered = parts[0] + "." + Base64URL.encode(com.nimbusds.jose.util.JSONObjectUtils.toJSONString(payload)) + "." + parts[2]
        assertEquals(CfAccessException.Reason.SIGNATURE, reasonOf { verifier().verify(tampered) })
    }

    @Test
    fun `HS256 and none are refused`() {
        val claims = JWTClaimsSet.Builder().issuer(ISS).audience(AUD).expirationTime(Date.from(start.plusSeconds(60))).build()
        val hs = SignedJWT(JWSHeader.Builder(JWSAlgorithm.HS256).keyID("key-1").build(), claims)
        hs.sign(MACSigner(ByteArray(32) { 7 }))
        assertEquals(CfAccessException.Reason.ALGORITHM, reasonOf { verifier().verify(hs.serialize()) })

        val none = Base64URL.encode("{\"alg\":\"none\",\"kid\":\"key-1\"}").toString() + "." +
            Base64URL.encode(claims.toString()).toString() + "."
        val reason = reasonOf { verifier().verify(none) }
        assertTrue(reason == CfAccessException.Reason.MALFORMED || reason == CfAccessException.Reason.ALGORITHM, "$reason")
        assertEquals(0, fetcher.calls.get())
    }

    @Test
    fun `malformed and missing tokens`() {
        val v = verifier()
        assertEquals(CfAccessException.Reason.MISSING, reasonOf { v.verify(null) })
        assertEquals(CfAccessException.Reason.MISSING, reasonOf { v.verify("  ") })
        assertEquals(CfAccessException.Reason.MALFORMED, reasonOf { v.verify("not.a.jwt") })
        assertEquals(CfAccessException.Reason.MALFORMED, reasonOf { v.verify("x".repeat(20_000)) })
        assertNull(v.verifyOrNull("garbage"))
    }

    @Test
    fun `unknown kid refetches and picks up a rotated key`() {
        val v = verifier()
        v.verify(sign(key1, start))
        assertEquals(1, fetcher.calls.get())

        // Cloudflare rotates: key-2 is published and starts signing.
        fetcher.body = jwks(key1, key2)
        clock.advance(31)
        val id = v.verify(sign(key2, clock.now))
        assertEquals("someone@example.com", id.email)
        assertEquals(2, fetcher.calls.get())

        // Both keys now come from the cache.
        v.verify(sign(key1, clock.now))
        v.verify(sign(key2, clock.now))
        assertEquals(2, fetcher.calls.get())
    }

    @Test
    fun `unknown kid refetch is rate limited`() {
        val v = verifier { minRefetchInterval(Duration.ofSeconds(30)) }
        v.verify(sign(key1, start))
        assertEquals(1, fetcher.calls.get())

        val bogus = rsaKey("made-up")
        repeat(20) {
            assertEquals(CfAccessException.Reason.UNKNOWN_KEY, reasonOf { v.verify(sign(bogus, start)) })
        }
        assertEquals(1, fetcher.calls.get(), "unknown kids right after a fetch must not refetch")

        clock.advance(31)
        assertEquals(CfAccessException.Reason.UNKNOWN_KEY, reasonOf { v.verify(sign(bogus, clock.now)) })
        assertEquals(2, fetcher.calls.get())
        repeat(5) { reasonOf { v.verify(sign(bogus, clock.now)) } }
        assertEquals(2, fetcher.calls.get())
    }

    @Test
    fun `stale keys are refetched after the ttl`() {
        val v = verifier { keysTtl(Duration.ofMinutes(10)) }
        v.verify(sign(key1, start))
        clock.advance(300)
        v.verify(sign(key1, clock.now))
        assertEquals(1, fetcher.calls.get())
        clock.advance(301)
        v.verify(sign(key1, clock.now))
        assertEquals(2, fetcher.calls.get())
    }

    @Test
    fun `cached keys keep working when a refetch fails`() {
        val v = verifier { keysTtl(Duration.ofMinutes(10)) }
        v.verify(sign(key1, start))
        fetcher.failure = IOException("network down")
        clock.advance(700)
        val id = v.verify(sign(key1, clock.now))
        assertEquals("someone@example.com", id.email)
        assertEquals(2, fetcher.calls.get())
    }

    @Test
    fun `first fetch failure reports keys unavailable`() {
        fetcher.failure = IOException("network down")
        val e = assertThrows<CfAccessException> { verifier().verify(sign(key1, start)) }
        assertEquals(CfAccessException.Reason.KEYS_UNAVAILABLE, e.reason)
        assertTrue(e.cause is IOException)
    }

    @Test
    fun `refreshKeys throws on a bad key set`() {
        fetcher.body = "{\"keys\":[]}"
        assertThrows<IllegalArgumentException> { verifier().refreshKeys() }
    }

    @Test
    fun `builder needs an audience and normalizes the team domain`() {
        assertThrows<IllegalStateException> { CfAccessVerifier.builder(TEAM).build() }
        assertThrows<IllegalArgumentException> { CfAccessVerifier.builder(TEAM).audience(" ") }
        assertEquals(TEAM, CfAccessVerifier.builder("https://Example.cloudflareaccess.com/").audience(AUD).build().teamDomain)
        assertEquals(TEAM, CfAccessVerifier.builder("example").audience(AUD).build().teamDomain)
        assertEquals("access.example.org", CfAccessVerifier.builder("access.example.org").audience(AUD).build().teamDomain)
        assertThrows<IllegalArgumentException> { CfAccessVerifier.builder("http://example.cloudflareaccess.com") }
        assertThrows<IllegalArgumentException> { CfAccessVerifier.builder("example.cloudflareaccess.com/path") }
        assertThrows<IllegalArgumentException> { CfAccessVerifier.builder("") }
    }

    @Test
    fun `key set filtering keeps only RS256 signing keys with a kid`() {
        val enc = com.nimbusds.jose.jwk.gen.RSAKeyGenerator(2048).keyID("enc").keyUse(com.nimbusds.jose.jwk.KeyUse.ENCRYPTION).generate()
        val rs384 = com.nimbusds.jose.jwk.gen.RSAKeyGenerator(2048).keyID("rs384").algorithm(JWSAlgorithm.RS384).generate()
        val ec = com.nimbusds.jose.jwk.gen.ECKeyGenerator(com.nimbusds.jose.jwk.Curve.P_256).keyID("ec").generate()
        val noKid = com.nimbusds.jose.jwk.gen.RSAKeyGenerator(2048).generate()
        fetcher.body = com.nimbusds.jose.jwk.JWKSet(listOf(enc, rs384, ec, noKid, key1).map { it.toPublicJWK() }).toString()
        val v = verifier()
        v.verify(sign(key1, start))
        clock.advance(31)
        assertEquals(CfAccessException.Reason.UNKNOWN_KEY, reasonOf { v.verify(sign(enc, clock.now)) })
        clock.advance(31)
        assertEquals(CfAccessException.Reason.UNKNOWN_KEY, reasonOf { v.verify(sign(rs384, clock.now)) })
    }

    @Test
    fun `other RSA algorithms are refused even with a valid key`() {
        assertEquals(CfAccessException.Reason.ALGORITHM, reasonOf { verifier().verify(sign(key1, start, alg = JWSAlgorithm.RS384)) })
        assertEquals(CfAccessException.Reason.ALGORITHM, reasonOf { verifier().verify(sign(key1, start, alg = JWSAlgorithm.PS256)) })
    }

    @Test
    fun `header without kid is refused`() {
        val claims = JWTClaimsSet.Builder().issuer(ISS).audience(AUD).expirationTime(Date.from(start.plusSeconds(60))).build()
        val jwt = SignedJWT(JWSHeader.Builder(JWSAlgorithm.RS256).build(), claims)
        jwt.sign(com.nimbusds.jose.crypto.RSASSASigner(key1))
        assertEquals(CfAccessException.Reason.MALFORMED, reasonOf { verifier().verify(jwt.serialize()) })
    }

    @Test
    fun `control characters in token values stay out of messages`() {
        val token = sign(key1, start, iss = "https://evil\r\nInjected: yes")
        val e = assertThrows<CfAccessException> { verifier().verify(token) }
        assertFalse(e.message!!.contains('\n'))
    }

    @Test
    fun `keys recover after the first fetch fails`() {
        fetcher.failure = IOException("network down")
        val v = verifier()
        assertEquals(CfAccessException.Reason.KEYS_UNAVAILABLE, reasonOf { v.verify(sign(key1, start)) })
        fetcher.failure = null
        assertEquals(CfAccessException.Reason.KEYS_UNAVAILABLE, reasonOf { v.verify(sign(key1, start)) })
        assertEquals(1, fetcher.calls.get())
        clock.advance(31)
        v.verify(sign(key1, clock.now))
    }

    @Test
    fun `stale keys stop working after maxStale`() {
        val v = verifier { keysTtl(Duration.ofMinutes(10)); maxStale(Duration.ofHours(1)) }
        v.verify(sign(key1, start))
        fetcher.failure = IOException("network down")
        clock.advance(1800)
        v.verify(sign(key1, clock.now))
        clock.advance(1900)
        assertEquals(CfAccessException.Reason.KEYS_UNAVAILABLE, reasonOf { v.verify(sign(key1, clock.now)) })
    }

    @Test
    fun `builder limits`() {
        assertThrows<IllegalArgumentException> { CfAccessVerifier.builder(TEAM).minRefetchInterval(Duration.ZERO) }
        assertThrows<IllegalStateException> {
            CfAccessVerifier.builder(TEAM).audience(AUD).keysTtl(Duration.ofHours(2)).maxStale(Duration.ofHours(1)).build()
        }
    }

    @Test
    fun `concurrent requests on a stale cache fetch once`() {
        val slow = object : JwksFetcher {
            val calls = java.util.concurrent.atomic.AtomicInteger()
            override fun fetch(url: URI): String {
                calls.incrementAndGet()
                Thread.sleep(200)
                return jwks(key1)
            }
        }
        val v = CfAccessVerifier.builder(TEAM).audience(AUD).fetcher(slow).clock(clock).build()
        val token = sign(key1, start)
        val pool = java.util.concurrent.Executors.newFixedThreadPool(16)
        try {
            val results = (1..32).map { pool.submit<CfAccessIdentity> { v.verify(token) } }
            results.forEach { it.get() }
        } finally {
            pool.shutdownNow()
        }
        assertEquals(1, slow.calls.get())
    }
}
