package io.github.happyx94.cfaccess

import com.sun.net.httpserver.HttpServer
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.URI
import java.time.Instant
import java.util.concurrent.atomic.AtomicInteger

class HttpJwksFetcherTest {
    private val server = HttpServer.create(InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0)
    private val hits = AtomicInteger()
    @Volatile private var body = ""
    @Volatile private var status = 200

    init {
        server.createContext("/cdn-cgi/access/certs") { ex ->
            hits.incrementAndGet()
            val bytes = body.toByteArray()
            ex.responseHeaders.add("Content-Type", "application/json")
            ex.sendResponseHeaders(status, bytes.size.toLong())
            ex.responseBody.use { it.write(bytes) }
        }
        server.createContext("/stall") { ex ->
            ex.sendResponseHeaders(200, 100)
            ex.responseBody.write("{\"keys\":".toByteArray())
            ex.responseBody.flush()
            Thread.sleep(5_000)
            ex.close()
        }
        server.executor = java.util.concurrent.Executors.newCachedThreadPool()
        server.createContext("/redirect") { ex ->
            ex.responseHeaders.add("Location", "/cdn-cgi/access/certs")
            ex.sendResponseHeaders(302, -1)
            ex.close()
        }
        server.start()
    }

    private fun url(path: String) = URI.create("http://127.0.0.1:${server.address.port}$path")

    @AfterEach
    fun stop() {
        server.stop(0)
        (server.executor as java.util.concurrent.ExecutorService).shutdownNow()
    }

    @Test
    fun `verifies against a local key set over HTTP and refetches on rotation`() {
        val start = Instant.now()
        val key1 = rsaKey("k1")
        val key2 = rsaKey("k2")
        body = jwks(key1)
        val clock = MutableClock(start)
        val v = CfAccessVerifier.builder(TEAM).audience(AUD)
            .certsUrl(url("/cdn-cgi/access/certs"))
            .clock(clock)
            .build()
        v.verify(sign(key1, start))
        body = jwks(key1, key2)
        clock.advance(31)
        v.verify(sign(key2, start))
        v.verify(sign(key1, start))
        assertEquals(2, hits.get())
    }

    @Test
    fun `non 200 and redirects fail`() {
        body = "{}"
        status = 500
        assertThrows<IOException> { HttpJwksFetcher().fetch(url("/cdn-cgi/access/certs")) }
        assertThrows<IOException> { HttpJwksFetcher().fetch(url("/redirect")) }
    }

    @Test
    fun `oversized body fails`() {
        body = "x".repeat(2048)
        assertThrows<IOException> { HttpJwksFetcher(maxBytes = 1024).fetch(url("/cdn-cgi/access/certs")) }
        assertEquals("x".repeat(2048), HttpJwksFetcher(maxBytes = 4096).fetch(url("/cdn-cgi/access/certs")))
    }

    @Test
    fun `a body that stalls times out`() {
        val t0 = System.nanoTime()
        assertThrows<IOException> { HttpJwksFetcher(timeout = java.time.Duration.ofMillis(500)).fetch(url("/stall")) }
        val ms = (System.nanoTime() - t0) / 1_000_000
        assert(ms < 3_000) { "took $ms ms" }
    }

    @Test
    fun `plain http is refused except on loopback`() {
        assertThrows<IllegalArgumentException> {
            CfAccessVerifier.builder(TEAM).certsUrl(URI.create("http://example.com/certs"))
        }
        CfAccessVerifier.builder(TEAM).certsUrl(URI.create("http://localhost:1/certs"))
        CfAccessVerifier.builder(TEAM).certsUrl(URI.create("https://example.com/certs"))
    }
}
