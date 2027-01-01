package io.github.happyx94.cfaccess.ktor

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import io.github.happyx94.cfaccess.CfAccessException
import io.github.happyx94.cfaccess.CfAccessVerifier
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.server.auth.Authentication
import io.ktor.server.auth.authenticate
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.ktor.server.testing.testApplication
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import java.time.Instant
import java.util.Date

class CfAccessAuthTest {
    private val team = "example.cloudflareaccess.com"
    private val aud = "aud-tag"
    private val key: RSAKey = RSAKeyGenerator(2048).keyID("k1").generate()
    private val verifier = CfAccessVerifier.builder(team).audience(aud)
        .fetcher { JWKSet(key.toPublicJWK()).toString() }
        .build()

    private fun token(email: String = "someone@example.com", audience: String = aud, exp: Instant = Instant.now().plusSeconds(600)): String {
        val claims = JWTClaimsSet.Builder().issuer("https://$team").audience(audience).subject("s")
            .expirationTime(Date.from(exp)).claim("email", email).build()
        return SignedJWT(JWSHeader.Builder(JWSAlgorithm.RS256).keyID("k1").build(), claims)
            .apply { sign(RSASSASigner(key)) }.serialize()
    }

    private fun app(block: suspend io.ktor.server.testing.ApplicationTestBuilder.() -> Unit) = testApplication {
        install(Authentication) {
            cfAccess { verifier = this@CfAccessAuthTest.verifier }
            cfAccess("admins") {
                verifier = this@CfAccessAuthTest.verifier
                readCookie = false
                validate { id -> id.takeIf { it.email == "admin@example.com" } }
                onDenied { call, error: CfAccessException? ->
                    call.respondText("denied: ${error?.reason ?: "no token"}", status = HttpStatusCode.Forbidden)
                }
            }
        }
        routing {
            get("/open") { call.respondText("open") }
            authenticate {
                get("/me") { call.respondText(call.cfAccessIdentity!!.name) }
            }
            authenticate(optional = true) {
                get("/maybe") { call.respondText(call.cfAccessIdentity?.name ?: "anonymous") }
            }
            authenticate("admins") {
                get("/admin") { call.respondText("admin ${call.cfAccessIdentity!!.name}") }
            }
        }
        block()
    }

    @Test
    fun `header token is accepted`() = app {
        val r = client.get("/me") { header("Cf-Access-Jwt-Assertion", token()) }
        assertEquals(HttpStatusCode.OK, r.status)
        assertEquals("someone@example.com", r.bodyAsText())
    }

    @Test
    fun `cookie token is accepted`() = app {
        val r = client.get("/me") { header(HttpHeaders.Cookie, "a=b; CF_Authorization=${token()}") }
        assertEquals(HttpStatusCode.OK, r.status)
    }

    @Test
    fun `missing or bad token gets 403`() = app {
        assertEquals(HttpStatusCode.Forbidden, client.get("/me").status)
        assertEquals(HttpStatusCode.Forbidden, client.get("/me") { header("Cf-Access-Jwt-Assertion", token(audience = "other")) }.status)
        assertEquals(HttpStatusCode.Forbidden, client.get("/me") { header("Cf-Access-Jwt-Assertion", "junk") }.status)
        assertEquals(HttpStatusCode.OK, client.get("/open").status)
    }

    @Test
    fun `validate and onDenied`() = app {
        val ok = client.get("/admin") { header("Cf-Access-Jwt-Assertion", token("admin@example.com")) }
        assertEquals("admin admin@example.com", ok.bodyAsText())

        val notAdmin = client.get("/admin") { header("Cf-Access-Jwt-Assertion", token()) }
        assertEquals(HttpStatusCode.Forbidden, notAdmin.status)

        val expired = client.get("/admin") {
            header("Cf-Access-Jwt-Assertion", token("admin@example.com", exp = Instant.now().minusSeconds(600)))
        }
        assertEquals("denied: EXPIRED", expired.bodyAsText())

        val cookieOnly = client.get("/admin") { header(HttpHeaders.Cookie, "CF_Authorization=${token("admin@example.com")}") }
        assertEquals("denied: no token", cookieOnly.bodyAsText())
    }

    @Test
    fun `optional authentication`() = app {
        assertEquals("anonymous", client.get("/maybe").bodyAsText())
        assertEquals("someone@example.com", client.get("/maybe") { header("Cf-Access-Jwt-Assertion", token()) }.bodyAsText())
    }

    @Test
    fun `cookies split over two headers`() = app {
        val r = client.get("/me") {
            header(HttpHeaders.Cookie, "a=b")
            header(HttpHeaders.Cookie, "CF_Authorization=${token()}")
        }
        assertEquals(HttpStatusCode.OK, r.status)
    }
}
