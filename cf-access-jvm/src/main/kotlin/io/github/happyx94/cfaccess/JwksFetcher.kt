package io.github.happyx94.cfaccess

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.ByteBuffer
import java.time.Duration
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CompletionStage
import java.util.concurrent.ExecutionException
import java.util.concurrent.Flow
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/**
 * Loads the team's key set (the JSON at `/cdn-cgi/access/certs`).
 *
 * The default is [HttpJwksFetcher]. Supply your own to go through a proxy or an existing HTTP client.
 * Throw on any failure; the verifier keeps using cached keys. Don't block for long: the verifier holds a lock
 * while fetching.
 */
public fun interface JwksFetcher {
    @Throws(IOException::class)
    public fun fetch(url: URI): String
}

/**
 * [JwksFetcher] on `java.net.http.HttpClient`. The whole exchange, body included, must finish within [timeout].
 * Redirects are not followed, only 200 is accepted and bodies over [maxBytes] are refused.
 *
 * When you pass your own [client], its connect timeout and redirect policy are yours to set.
 */
public class HttpJwksFetcher @JvmOverloads constructor(
    private val timeout: Duration = Duration.ofSeconds(5),
    private val maxBytes: Int = 1 shl 20,
    private val client: HttpClient = HttpClient.newBuilder()
        .connectTimeout(timeout)
        .followRedirects(HttpClient.Redirect.NEVER)
        .build(),
) : JwksFetcher {

    init {
        require(!timeout.isNegative && !timeout.isZero) { "timeout must be positive" }
        require(maxBytes in 1..(16 shl 20)) { "maxBytes must be between 1 and 16 MiB" }
    }

    override fun fetch(url: URI): String {
        val request = HttpRequest.newBuilder(url)
            .timeout(timeout)
            .header("Accept", "application/json")
            .GET()
            .build()
        val future = client.sendAsync(request) { LimitedBody(maxBytes) }
        val response = try {
            future.get(timeout.toMillis(), TimeUnit.MILLISECONDS)
        } catch (e: TimeoutException) {
            future.cancel(true)
            throw IOException("fetching $url took longer than $timeout", e)
        } catch (e: InterruptedException) {
            future.cancel(true)
            Thread.currentThread().interrupt()
            throw IOException("interrupted fetching $url", e)
        } catch (e: ExecutionException) {
            val cause = e.cause
            throw cause as? IOException ?: IOException("fetching $url failed: ${cause?.message}", cause)
        }
        if (response.statusCode() != 200) {
            throw IOException("GET $url returned ${response.statusCode()}")
        }
        return String(response.body(), Charsets.UTF_8)
    }

    private class LimitedBody(private val max: Int) : HttpResponse.BodySubscriber<ByteArray> {
        private val result = CompletableFuture<ByteArray>()
        private val out = ByteArrayOutputStream()
        private var subscription: Flow.Subscription? = null

        override fun getBody(): CompletionStage<ByteArray> = result

        override fun onSubscribe(subscription: Flow.Subscription) {
            this.subscription = subscription
            subscription.request(Long.MAX_VALUE)
        }

        override fun onNext(item: List<ByteBuffer>) {
            if (result.isDone) return
            for (buffer in item) {
                if (out.size().toLong() + buffer.remaining() > max) {
                    subscription?.cancel()
                    result.completeExceptionally(IOException("key set is larger than $max bytes"))
                    return
                }
                val bytes = ByteArray(buffer.remaining())
                buffer.get(bytes)
                out.write(bytes)
            }
        }

        override fun onError(throwable: Throwable) {
            result.completeExceptionally(throwable)
        }

        override fun onComplete() {
            result.complete(out.toByteArray())
        }
    }
}
