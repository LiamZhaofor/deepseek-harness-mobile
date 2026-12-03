package com.labteto.dshmobile.connection

import okhttp3.Cookie
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import java.io.IOException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

/**
 * Keeps a browser sign-in going after its application token runs out, without the browser: what
 * `cloudflared` does with the org token it keeps beside each application token.
 *
 * The org token is the team's own session, the `CF_Authorization` cookie of
 * `<team>.cloudflareaccess.com`, which the transfer hands over with the application token
 * (`send_org_token=true`, see [CloudflareAccessBrowserLogin]). On the team's login page it is a
 * browser that is already signed in, so Access sends it straight on to the application's
 * `/cdn-cgi/access/authorized` step, and that step sets a new application token. [exchange] follows
 * those redirects itself and keeps that cookie. It works for as long as the org token does, the
 * team's global session duration; after that only the browser will do.
 *
 * Synchronous, for [CloudflareAccessInterceptor] on OkHttp's threads. One renewal at a time per
 * hostname, and a caller that waited on another's takes the token it got. After a failed one the next
 * waits [RETRY_AFTER_FAILURE_MS], so a reconnect loop does not hammer Access with an org token it no
 * longer takes.
 */
class CloudflareAccessRenewal(
    client: OkHttpClient,
    /** The credential saved under exactly this hostname: a sign-in is never saved under a wildcard. */
    private val savedFor: (host: String) -> CloudflareAccessCredential?,
    /** Save a renewed application token, if the host still holds the sign-in with this org token; whether it did. */
    private val save: (host: String, orgToken: String, appToken: String) -> Boolean,
    private val appUrl: (host: String) -> HttpUrl = { host -> "https://$host/".toHttpUrl() },
    private val clock: () -> Long = System::currentTimeMillis,
) {
    /** Without the Access interceptors (the org token is the only credential here), and stopping at every redirect. */
    private val plain: OkHttpClient = client.newBuilder()
        .apply {
            interceptors().clear()
            networkInterceptors().clear()
        }
        .followRedirects(false)
        .followSslRedirects(false)
        .callTimeout(HOP_TIMEOUT_S, TimeUnit.SECONDS)
        .build()

    private val locks = ConcurrentHashMap<String, Any>()
    private val notBefore = ConcurrentHashMap<String, Long>()

    /**
     * [stale] with a fresh application token for [host] in place of its own, or null when there is none
     * to be had without the browser: no org token, an expired one, one Access no longer takes, or a
     * renewal that failed a moment ago.
     */
    fun renew(host: String, stale: CloudflareAccessCredential): CloudflareAccessCredential? =
        synchronized(locks.computeIfAbsent(host) { Any() }) {
            val saved = savedFor(host) ?: return null
            if (!saved.hasAppToken) return null
            // Renewed by another request while this one waited, or signed in again meanwhile.
            if (saved.appToken != stale.appToken) return saved
            val orgToken = saved.orgToken
            val now = clock()
            if (orgToken.isBlank() || CloudflareAccess.isExpired(orgToken, now, skewMs = 0)) return null
            if (now < (notBefore[host] ?: 0L)) return null
            val token = exchange(host, orgToken)
            if (token == null || !save(host, orgToken, token)) {
                notBefore[host] = clock() + RETRY_AFTER_FAILURE_MS
                return null
            }
            notBefore[host] = clock() + RETRY_AFTER_SUCCESS_MS
            saved.copy(appToken = token)
        }

    /**
     * The application token Access sets for [host] when [orgToken] signs in, or null when it does not.
     *
     * The requests `cloudflared` makes: HEAD all the way, the org token on the login page only (and
     * only Access's own or the application's), and the application's `CF_AppSession` cookie back to
     * its own authorized step. The answer to that step is the last one looked at: its cookie is the token.
     */
    internal fun exchange(host: String, orgToken: String): String? {
        val start = appUrl(host)
        val deadline = clock() + EXCHANGE_BUDGET_MS
        var url = start
        var appSession: String? = null
        repeat(MAX_HOPS) {
            if (clock() > deadline) return null
            val authorizedStep = isAuthorizedStep(url, start)
            val cookies = buildList {
                if (isLoginPage(url, start)) add("${CloudflareAccess.COOKIE_NAME}=$orgToken")
                if (authorizedStep) appSession?.let { add("$APP_SESSION_COOKIE=$it") }
            }
            val request = Request.Builder()
                .url(url)
                .head()
                .apply { if (cookies.isNotEmpty()) header("Cookie", cookies.joinToString("; ")) }
                .build()
            val response = try {
                plain.newCall(request).execute()
            } catch (e: IOException) {
                return null
            }
            response.use {
                if (authorizedStep) return appTokenFrom(response)
                if (url.host == start.host) cookie(response, APP_SESSION_COOKIE)?.let { found -> appSession = found.value }
                if (response.code !in 300..399) return null
                url = response.header("Location")?.let(url::resolve) ?: return null
            }
        }
        return null
    }

    private fun isLoginPage(url: HttpUrl, start: HttpUrl): Boolean =
        url.scheme == start.scheme &&
            url.encodedPath.startsWith(CloudflareAccessBrowserLogin.LOGIN_PATH) &&
            (url.host == start.host || CloudflareAccess.isAccessDomain(url.host))

    private fun isAuthorizedStep(url: HttpUrl, start: HttpUrl): Boolean =
        url.scheme == start.scheme && url.host == start.host && url.encodedPath.startsWith(AUTHORIZED_PATH)

    /** A token Access set and has not already expired: it sets an expired one for an org token it revoked. */
    private fun appTokenFrom(response: Response): String? {
        val now = clock()
        return cookie(response, CloudflareAccess.COOKIE_NAME)
            ?.takeIf { it.expiresAt > now }
            ?.value
            ?.takeUnless { CloudflareAccess.isExpired(it, now, skewMs = 0) }
    }

    private fun cookie(response: Response, name: String): Cookie? =
        Cookie.parseAll(response.request.url, response.headers).firstOrNull { it.name == name && it.value.isNotBlank() }

    internal companion object {
        const val AUTHORIZED_PATH = "/cdn-cgi/access/authorized"
        const val APP_SESSION_COOKIE = "CF_AppSession"

        /** Each hop gets what `cloudflared` gives its whole exchange; the whole of it gets [EXCHANGE_BUDGET_MS]. */
        const val HOP_TIMEOUT_S = 7L
        const val EXCHANGE_BUDGET_MS = 15_000L
        const val MAX_HOPS = 8
        const val RETRY_AFTER_FAILURE_MS = 5 * 60_000L

        /** A token just renewed that Access still turns away is not renewed again at once. */
        const val RETRY_AFTER_SUCCESS_MS = 30_000L
    }
}
