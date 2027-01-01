package io.github.happyx94.cfaccess.servlet

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import io.github.happyx94.cfaccess.CfAccessVerifier
import jakarta.servlet.FilterChain
import jakarta.servlet.FilterConfig
import jakarta.servlet.ServletException
import jakarta.servlet.ServletRequest
import jakarta.servlet.http.Cookie
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.lang.reflect.Proxy
import java.time.Instant
import java.util.Date

class CfAccessFilterTest {
    private val team = "example.cloudflareaccess.com"
    private val aud = "aud-tag"
    private val key: RSAKey = RSAKeyGenerator(2048).keyID("k1").generate()
    private val verifier = CfAccessVerifier.builder(team).audience(aud)
        .fetcher { com.nimbusds.jose.jwk.JWKSet(key.toPublicJWK()).toString() }
        .build()

    private fun token(audience: String = aud, exp: Instant = Instant.now().plusSeconds(600)): String {
        val claims = JWTClaimsSet.Builder().issuer("https://$team").audience(audience).subject("s")
            .expirationTime(Date.from(exp)).claim("email", "someone@example.com").build()
        return SignedJWT(JWSHeader.Builder(JWSAlgorithm.RS256).keyID("k1").build(), claims)
            .apply { sign(RSASSASigner(key)) }.serialize()
    }

    private class FakeRequest(val headers: Map<String, String>, val cookies: Array<Cookie>? = null) {
        val attrs = HashMap<String, Any>()
        val proxy: HttpServletRequest = Proxy.newProxyInstance(
            HttpServletRequest::class.java.classLoader, arrayOf(HttpServletRequest::class.java),
        ) { _, m, args ->
            when (m.name) {
                "getHeader" -> headers.entries.firstOrNull { it.key.equals(args[0] as String, true) }?.value
                "getHeaders" -> java.util.Collections.enumeration(
                    headers.entries.filter { it.key.equals(args[0] as String, true) }.flatMap { it.value.split("\u0000") },
                )
                "getCookies" -> cookies
                "setAttribute" -> { attrs[args[0] as String] = args[1]; null }
                "getAttribute" -> attrs[args[0] as String]
                "getUserPrincipal" -> null
                "getRemoteUser" -> null
                "toString" -> "FakeRequest"
                "hashCode" -> 0
                else -> throw UnsupportedOperationException(m.name)
            }
        } as HttpServletRequest
    }

    private class FakeResponse {
        var error: Int? = null
        val proxy: HttpServletResponse = Proxy.newProxyInstance(
            HttpServletResponse::class.java.classLoader, arrayOf(HttpServletResponse::class.java),
        ) { _, m, args ->
            when (m.name) {
                "sendError" -> { error = args[0] as Int; null }
                "toString" -> "FakeResponse"
                "hashCode" -> 0
                else -> throw UnsupportedOperationException(m.name)
            }
        } as HttpServletResponse
    }

    private class RecordingChain : FilterChain {
        var request: ServletRequest? = null
        override fun doFilter(request: ServletRequest, response: jakarta.servlet.ServletResponse) {
            this.request = request
        }
    }

    @Test
    fun `valid header passes with a principal`() {
        val req = FakeRequest(mapOf("Cf-Access-Jwt-Assertion" to token()))
        val res = FakeResponse()
        val chain = RecordingChain()
        CfAccessFilter(verifier).doFilter(req.proxy, res.proxy, chain)
        assertNull(res.error)
        val passed = chain.request as HttpServletRequest
        assertEquals("someone@example.com", passed.userPrincipal.name)
        assertEquals("someone@example.com", passed.remoteUser)
        assertEquals(CfAccessFilter.AUTH_TYPE, passed.authType)
        assertNotNull(CfAccessFilter.identity(req.proxy))
    }

    @Test
    fun `cookie header and parsed cookies pass`() {
        val chain = RecordingChain()
        CfAccessFilter(verifier).doFilter(FakeRequest(mapOf("Cookie" to "CF_Authorization=${token()}")).proxy, FakeResponse().proxy, chain)
        assertNotNull(chain.request)

        val chain2 = RecordingChain()
        val req = FakeRequest(emptyMap(), arrayOf(Cookie("CF_Authorization", token())))
        CfAccessFilter(verifier).doFilter(req.proxy, FakeResponse().proxy, chain2)
        assertNotNull(chain2.request)
    }

    @Test
    fun `cookie split over two headers is found`() {
        val chain = RecordingChain()
        val req = FakeRequest(mapOf("Cookie" to "a=1\u0000CF_Authorization=${token()}"))
        CfAccessFilter(verifier).doFilter(req.proxy, FakeResponse().proxy, chain)
        assertNotNull(chain.request)
    }

    @Test
    fun `missing and wrong audience get 403`() {
        val bad = listOf(
            emptyMap(),
            mapOf("Cf-Access-Jwt-Assertion" to token("other")),
            mapOf("Cf-Access-Jwt-Assertion" to token(exp = Instant.now().minusSeconds(600))),
            mapOf("Cf-Access-Jwt-Assertion" to token().dropLast(4) + "AAAA"),
        )
        for (headers in bad) {
            val res = FakeResponse()
            val chain = RecordingChain()
            CfAccessFilter(verifier).doFilter(FakeRequest(headers).proxy, res.proxy, chain)
            assertEquals(403, res.error)
            assertNull(chain.request)
        }
    }

    @Test
    fun `init parameters build a verifier`() {
        fun config(params: Map<String, String>) = Proxy.newProxyInstance(
            FilterConfig::class.java.classLoader, arrayOf(FilterConfig::class.java),
        ) { _, m, args -> if (m.name == "getInitParameter") params[args[0] as String] else null } as FilterConfig

        CfAccessFilter().init(config(mapOf("teamDomain" to team, "audience" to "a, b")))
        assertThrows<ServletException> { CfAccessFilter().init(config(mapOf("teamDomain" to team))) }
        assertThrows<ServletException> { CfAccessFilter().init(config(mapOf("audience" to "a"))) }
        val uninitialized = CfAccessFilter()
        assertThrows<ServletException> {
            uninitialized.doFilter(FakeRequest(emptyMap()).proxy, FakeResponse().proxy, RecordingChain())
        }
    }
}
