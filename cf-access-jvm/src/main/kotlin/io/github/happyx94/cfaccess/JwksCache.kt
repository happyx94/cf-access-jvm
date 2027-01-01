package io.github.happyx94.cfaccess

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.KeyUse
import com.nimbusds.jose.jwk.RSAKey
import java.net.URI
import java.security.interfaces.RSAPublicKey
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.util.concurrent.locks.ReentrantLock

/**
 * Key cache keyed by `kid`.
 *
 * - A known key is served from memory until [ttl] passes.
 * - An unknown `kid`, or a stale cache, triggers a fetch, at most once per [minRefetch], so a stream of
 *   made-up key ids can't turn into a stream of requests to Cloudflare.
 * - A failed fetch keeps the old keys for up to [maxStale] after the last good fetch. While one thread
 *   fetches, requests with a known `kid` keep using the old keys instead of waiting.
 */
internal class JwksCache(
    private val url: URI,
    private val fetcher: JwksFetcher,
    private val ttl: Duration,
    private val minRefetch: Duration,
    private val maxStale: Duration,
    private val clock: Clock,
) {
    private class Snapshot(val keys: Map<String, RSAPublicKey>, val fetchedAt: Instant)

    private val lock = ReentrantLock()

    @Volatile
    private var snapshot: Snapshot? = null

    @Volatile
    private var lastAttempt: Instant? = null

    @Volatile
    var lastError: Throwable? = null
        private set

    fun hasKeys(now: Instant = clock.instant()): Boolean = usable(now) != null

    fun key(kid: String): RSAPublicKey? {
        val now = clock.instant()
        val s = usable(now)
        val known = s?.keys?.get(kid)
        if (known != null) {
            if (isFresh(s, now) || insideRefetchWindow(now)) return known
            // Stale: refresh, but don't queue behind a fetch already running.
            if (!lock.tryLock()) return known
        } else {
            lock.lock()
        }
        try {
            val current = usable(now)
            current?.keys?.get(kid)?.let { if (isFresh(current, now)) return it }
            if (insideRefetchWindow(now)) return current?.keys?.get(kid)
            lastAttempt = now
            try {
                snapshot = Snapshot(parse(fetcher.fetch(url)), now)
                lastError = null
            } catch (e: Exception) {
                lastError = e
            }
            return usable(now)?.keys?.get(kid)
        } finally {
            lock.unlock()
        }
    }

    /** Fetches now, ignoring the rate limit. Throws on failure; the old keys stay in place. */
    fun refresh() {
        lock.lock()
        try {
            val now = clock.instant()
            lastAttempt = now
            try {
                snapshot = Snapshot(parse(fetcher.fetch(url)), now)
                lastError = null
            } catch (e: Exception) {
                lastError = e
                throw e
            }
        } finally {
            lock.unlock()
        }
    }

    private fun usable(now: Instant): Snapshot? = snapshot?.takeIf { now.isBefore(it.fetchedAt.plus(maxStale)) }

    private fun isFresh(s: Snapshot, now: Instant) = now.isBefore(s.fetchedAt.plus(ttl))

    private fun insideRefetchWindow(now: Instant): Boolean {
        val last = lastAttempt ?: return false
        return now.isBefore(last.plus(minRefetch))
    }

    private fun parse(json: String): Map<String, RSAPublicKey> {
        val set = JWKSet.parse(json)
        val out = LinkedHashMap<String, RSAPublicKey>()
        for (jwk in set.keys) {
            if (jwk !is RSAKey) continue
            val kid = jwk.keyID ?: continue
            if (jwk.keyUse != null && jwk.keyUse != KeyUse.SIGNATURE) continue
            if (jwk.algorithm != null && jwk.algorithm != JWSAlgorithm.RS256) continue
            out[kid] = jwk.toRSAPublicKey()
        }
        require(out.isNotEmpty()) { "no usable RS256 keys in the key set at $url" }
        return out
    }
}
