package com.labteto.dshmobile.connection

import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.Call
import okhttp3.Callback
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import java.io.IOException
import java.security.SecureRandom
import java.util.Base64
import java.util.Locale
import java.util.concurrent.TimeUnit
import javax.inject.Inject
import javax.inject.Singleton
import kotlin.coroutines.coroutineContext
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * Sign in to Cloudflare Access in the phone's own browser and get the application token back: the
 * flow `cloudflared access login` runs on a computer.
 *
 * 1. [discover] asks the hostname which Access application guards it. Access answers a request that
 *    carries `cf-access-metadata-request: true` with a `cf-access-metadata` JWT naming the
 *    application's AUD tag and the team's domain.
 * 2. [begin] makes a key pair for this one sign-in and builds the `/cdn-cgi/access/cli` address. The
 *    caller opens it in the browser, where the user signs in with whatever the team uses, Google
 *    included: it is a real browser, not an embedded web view Google refuses.
 * 3. [await] long-polls Cloudflare's transfer service, keyed by the public key, until the browser
 *    is done. The answer is the application token (and the team's org token), sealed with
 *    [NaclBox] to that public key, so the service and anyone between hold nothing they can use.
 *
 * The requests go out on a client without the Access interceptors: a stale saved token must not ride
 * along, and the redirect to the sign-in page is the answer here, not a failure to turn into a 511.
 */
@Singleton
class CloudflareAccessBrowserLogin internal constructor(
    client: OkHttpClient,
    private val appUrl: (host: String) -> HttpUrl,
    private val transferService: (fedramp: Boolean) -> HttpUrl,
    private val random: SecureRandom,
    private val pollDelayMs: Long,
    private val clock: () -> Long,
) {
    @Inject
    constructor(client: OkHttpClient) : this(
        client = client,
        appUrl = { host -> "https://$host/".toHttpUrl() },
        transferService = { fedramp -> (if (fedramp) FED_TRANSFER_SERVICE else TRANSFER_SERVICE).toHttpUrl() },
        random = SecureRandom(),
        pollDelayMs = 1_000,
        clock = System::currentTimeMillis,
    )

    /** The Access application in front of a hostname. */
    data class AppInfo(val host: String, val aud: String, val authDomain: String?)

    /** One sign-in in progress: open [signInUrl] in a browser, then [await] it. */
    class Attempt internal constructor(
        val host: String,
        val signInUrl: String,
        internal val transferUrl: HttpUrl,
        internal val keys: NaclBox.KeyPair,
    )

    /** What the transfer hands back. [orgToken] is the team-wide session, blank when it sent none. */
    data class Tokens(val appToken: String, val orgToken: String) {
        override fun toString(): String = "Tokens(appToken=set, orgToken=${if (orgToken.isBlank()) "none" else "set"})"
    }

    enum class Failure {
        /** The hostname answered, but not as an Access application. */
        NOT_BEHIND_ACCESS,

        /** The hostname or Cloudflare's transfer service could not be reached. */
        UNREACHABLE,

        /** Nobody finished the sign-in in the browser in time. */
        TIMED_OUT,

        /** Cloudflare answered with something that is not a sealed token for this sign-in. */
        REJECTED,
    }

    class LoginException(val failure: Failure, message: String, cause: Throwable? = null) : IOException(message, cause)

    private val plain: OkHttpClient = client.newBuilder()
        .apply {
            interceptors().clear()
            networkInterceptors().clear()
        }
        .followRedirects(false)
        .followSslRedirects(false)
        .build()

    private val metadataClient: OkHttpClient = plain.newBuilder()
        .callTimeout(METADATA_TIMEOUT_S, TimeUnit.SECONDS)
        .build()

    /** The transfer service holds each poll open for a while before it says "not yet". */
    private val pollClient: OkHttpClient = plain.newBuilder()
        .readTimeout(POLL_TIMEOUT_S, TimeUnit.SECONDS)
        .callTimeout(POLL_TIMEOUT_S + 5, TimeUnit.SECONDS)
        .build()

    /** Which Access application guards [host] (already normalized, not a wildcard). */
    suspend fun discover(host: String): AppInfo {
        val url = appUrl(host)
        val request = Request.Builder()
            .url(url)
            .head()
            .header(METADATA_REQUEST_HEADER, "true")
            .build()
        val response = try {
            metadataClient.newCall(request).awaitResponse()
        } catch (e: IOException) {
            throw LoginException(Failure.UNREACHABLE, "could not reach $host: ${e.message}", e)
        }
        response.close()
        return appInfoFrom(response, url, host)
            ?: throw LoginException(Failure.NOT_BEHIND_ACCESS, "$host did not answer as a Cloudflare Access application")
    }

    private fun appInfoFrom(response: Response, url: HttpUrl, host: String): AppInfo? {
        response.header(METADATA_RESPONSE_HEADER)?.let { jwt -> parseMetadata(jwt, host) }?.let { return it }
        // Older Access releases send no metadata, but the redirect to the login page carries the AUD as
        // `kid`, or a header does.
        response.header(AUD_HEADER)?.trim()?.takeIf(String::isNotEmpty)?.let { return AppInfo(host, it, null) }
        val location = response.header("Location")?.let(url::resolve) ?: return null
        if (!location.encodedPath.startsWith(LOGIN_PATH)) return null
        val kid = location.queryParameter("kid")?.takeIf(String::isNotBlank) ?: return null
        return AppInfo(host, kid, location.host)
    }

    /** A fresh key pair and the address to open for [app]. */
    fun begin(app: AppInfo): Attempt {
        val keys = NaclBox.keyPair(random)
        // URL-safe base64 with padding, as cloudflared sends it: the transfer service keys on this string.
        val publicKey = Base64.getUrlEncoder().encodeToString(keys.publicKey)
        val base = appUrl(app.host)
        val redirect = base.newBuilder()
            .encodedPath("/")
            .query(null)
            .addQueryParameter("aud", app.aud)
            .addQueryParameter("token", publicKey)
            .build()
        val signIn = base.newBuilder()
            .encodedPath(CLI_PATH)
            .query(null)
            .addQueryParameter("aud", app.aud)
            .addQueryParameter("edge_token_transfer", "true")
            .addQueryParameter("redirect_url", redirect.toString())
            .addQueryParameter("send_org_token", "true")
            .addQueryParameter("token", publicKey)
            .build()
        val fedramp = app.authDomain?.lowercase(Locale.ROOT)?.endsWith(FED_AUTH_DOMAIN_SUFFIX) == true
        val transfer = transferService(fedramp).newBuilder()
            .addPathSegment("transfer")
            .addPathSegment(publicKey)
            .build()
        return Attempt(app.host, signIn.toString(), transfer, keys)
    }

    /**
     * Wait for the browser to finish [attempt], at most [timeoutMs]. A dropped connection is retried
     * rather than ending the sign-in: the phone changes networks, and Android may hold back an app in
     * the background, while the user is in the browser.
     */
    suspend fun await(attempt: Attempt, timeoutMs: Long = DEFAULT_TIMEOUT_MS): Tokens {
        val deadline = clock() + timeoutMs
        var serverErrors = 0
        var lastError: IOException? = null
        while (true) {
            coroutineContext.ensureActive()
            if (clock() >= deadline) {
                throw if (lastError != null && serverErrors == 0) {
                    LoginException(Failure.UNREACHABLE, "the transfer service could not be reached", lastError)
                } else {
                    LoginException(Failure.TIMED_OUT, "the sign-in was not finished in time")
                }
            }
            val request = Request.Builder().url(attempt.transferUrl).get().build()
            val poll = try {
                pollClient.newCall(request).awaitResponse().use { response ->
                    Poll(
                        code = response.code,
                        body = if (response.code == 200) response.body?.string().orEmpty() else "",
                        serviceKey = response.header(SERVICE_KEY_HEADER),
                    )
                }
            } catch (e: IOException) {
                lastError = e
                delay(pollDelayMs * 2)
                continue
            }
            lastError = null
            if (poll.code == 200) return open(attempt, poll.body, poll.serviceKey)
            if (poll.code >= 500) {
                // cloudflared gives up on the first one; a short run of them is more often Cloudflare having
                // a moment than the sign-in being lost.
                serverErrors++
                if (serverErrors >= MAX_SERVER_ERRORS) {
                    throw LoginException(Failure.REJECTED, "the transfer service answered ${poll.code}")
                }
            } else {
                serverErrors = 0
            }
            delay(pollDelayMs)
        }
    }

    private class Poll(val code: Int, val body: String, val serviceKey: String?)

    private fun open(attempt: Attempt, body: String, serviceKey: String?): Tokens {
        val plainText = runCatching {
            val data = Base64.getDecoder().decode(body.trim())
            val sender = Base64.getUrlDecoder().decode(serviceKey.orEmpty().trim())
            if (data.size < NaclBox.NONCE_BYTES + NaclBox.TAG_BYTES || sender.size != NaclBox.KEY_BYTES) return@runCatching null
            NaclBox.open(
                sealed = data.copyOfRange(NaclBox.NONCE_BYTES, data.size),
                nonce = data.copyOfRange(0, NaclBox.NONCE_BYTES),
                theirPublicKey = sender,
                mySecretKey = attempt.keys.secretKey,
            )
        }.getOrNull() ?: throw LoginException(Failure.REJECTED, "the transfer answer did not open with this sign-in's key")
        val fields = runCatching { json.parseToJsonElement(String(plainText, Charsets.UTF_8)).jsonObject }.getOrNull()
        val appToken = fields?.string("app_token").orEmpty()
        if (appToken.isBlank()) throw LoginException(Failure.REJECTED, "the transfer answer carried no application token")
        return Tokens(appToken, fields?.string("org_token").orEmpty())
    }

    internal companion object {
        const val TRANSFER_SERVICE = "https://login.cloudflareaccess.org/"
        const val FED_TRANSFER_SERVICE = "https://login.fed.cloudflareaccess.org/"
        const val FED_AUTH_DOMAIN_SUFFIX = ".fed.cloudflareaccess.com"
        const val METADATA_REQUEST_HEADER = "cf-access-metadata-request"
        const val METADATA_RESPONSE_HEADER = "cf-access-metadata"
        const val AUD_HEADER = "CF-Access-Aud"
        const val SERVICE_KEY_HEADER = "service-public-key"
        const val CLI_PATH = "/cdn-cgi/access/cli"
        const val LOGIN_PATH = "/cdn-cgi/access/login"
        const val METADATA_TIMEOUT_S = 10L
        const val POLL_TIMEOUT_S = 70L
        const val MAX_SERVER_ERRORS = 3
        const val DEFAULT_TIMEOUT_MS = 10 * 60 * 1000L

        private val json = Json { ignoreUnknownKeys = true }

        /**
         * The application in a `cf-access-metadata` JWT, or null when it is not one for [host].
         *
         * Not signature-checked, unlike cloudflared: the answer came over TLS from [host] itself, and all a
         * forged one could do is send the user to sign in to a different application, whose token
         * Access would then refuse here.
         */
        fun parseMetadata(jwt: String, host: String): AppInfo? = runCatching {
            val payload = jwt.trim().split('.').getOrNull(1) ?: return null
            val padded = payload.padEnd((payload.length + 3) / 4 * 4, '=')
            val claims = json.parseToJsonElement(String(Base64.getUrlDecoder().decode(padded), Charsets.UTF_8)).jsonObject
            val type = claims.string("type")
            if (type != null && type != "match") return null
            val hostname = claims.string("hostname")
            if (hostname != null && !hostname.equals(host, ignoreCase = true)) return null
            val aud = when (val value = claims["aud"]) {
                is JsonPrimitive -> value.contentOrNull
                is JsonArray -> value.firstOrNull()?.jsonPrimitive?.contentOrNull
                else -> null
            }
            aud?.takeIf(String::isNotBlank)?.let { AppInfo(host, it, claims.string("auth_domain")) }
        }.getOrNull()

        private fun JsonObject.string(name: String): String? = (this[name] as? JsonPrimitive)?.contentOrNull
    }
}

/** [Call.enqueue] as a suspending call, cancelled with the coroutine. */
private suspend fun Call.awaitResponse(): Response =suspendCancellableCoroutine { continuation ->
    continuation.invokeOnCancellation { cancel() }
    enqueue(object : Callback {
        override fun onFailure(call: Call, e: IOException) {
            if (continuation.isActive) continuation.resumeWithException(e)
        }

        override fun onResponse(call: Call, response: Response) {
            if (continuation.isActive) continuation.resume(response) else response.close()
        }
    })
}
