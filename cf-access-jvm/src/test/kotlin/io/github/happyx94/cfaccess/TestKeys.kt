package io.github.happyx94.cfaccess

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.KeyUse
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import java.net.URI
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.util.Date
import java.util.concurrent.atomic.AtomicInteger

const val TEAM = "example.cloudflareaccess.com"
const val ISS = "https://$TEAM"
const val AUD = "4714c1358e65fe4b408ad6d432a5f878f08194bdb4752441fd56faefa9b2b6f2"

fun rsaKey(kid: String): RSAKey = RSAKeyGenerator(2048).keyID(kid).keyUse(KeyUse.SIGNATURE).generate()

/** Serializes public keys the way Access does, plus the extra fields it adds. */
fun jwks(vararg keys: RSAKey): String {
    val set = JWKSet(keys.map { it.toPublicJWK() }).toString()
    return set.removeSuffix("}") + ",\"public_cert\":{\"kid\":\"x\",\"cert\":\"-----BEGIN CERTIFICATE-----\"},\"public_certs\":[]}"
}

fun sign(
    key: RSAKey,
    now: Instant,
    iss: String = ISS,
    aud: List<String> = listOf(AUD),
    exp: Instant? = now.plusSeconds(3600),
    nbf: Instant? = now.minusSeconds(5),
    email: String? = "someone@example.com",
    extra: Map<String, Any> = emptyMap(),
    kid: String = key.keyID,
    alg: JWSAlgorithm = JWSAlgorithm.RS256,
): String {
    val claims = JWTClaimsSet.Builder()
        .issuer(iss)
        .audience(aud)
        .subject("7335d417-61da-459d-899c-0a01c76a2f94")
        .issueTime(Date.from(now.minusSeconds(5)))
        .claim("type", "app")
        .claim("country", "US")
    exp?.let { claims.expirationTime(Date.from(it)) }
    nbf?.let { claims.notBeforeTime(Date.from(it)) }
    email?.let { claims.claim("email", it) }
    extra.forEach { (k, v) -> claims.claim(k, v) }
    val jwt = SignedJWT(JWSHeader.Builder(alg).keyID(kid).build(), claims.build())
    jwt.sign(RSASSASigner(key))
    return jwt.serialize()
}

class MutableClock(var now: Instant) : Clock() {
    override fun getZone() = ZoneOffset.UTC
    override fun withZone(zone: java.time.ZoneId?) = this
    override fun instant() = now
    fun advance(seconds: Long) {
        now = now.plusSeconds(seconds)
    }
}

class FakeFetcher(var body: String) : JwksFetcher {
    val calls = AtomicInteger()
    var failure: Exception? = null
    var lastUrl: URI? = null

    override fun fetch(url: URI): String {
        calls.incrementAndGet()
        lastUrl = url
        failure?.let { throw it }
        return body
    }
}
