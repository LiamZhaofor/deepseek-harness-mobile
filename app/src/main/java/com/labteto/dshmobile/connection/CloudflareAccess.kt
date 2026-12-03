package com.labteto.dshmobile.connection

import com.labteto.dshmobile.core.wire.CLOUDFLARE_ACCESS_STATUS
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.Request
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import java.util.Base64
import java.util.Locale

/**
 * What this device holds to get through Cloudflare Access in front of one hostname.
 *
 * A harness published with a Cloudflare Tunnel and protected by an Access application answers no
 * request at all until Access has let it through, and Access only does that for a request carrying
 * one of two things:
 *
 *  - a **service token** — the `CF-Access-Client-Id` / `CF-Access-Client-Secret` pair, for an Access
 *    policy with the *Service Auth* action. Made for clients like this one: no browser, no expiry
 *    beyond the one chosen when the token was created.
 *  - an **application token** — the JWT Access sets as the `CF_Authorization` cookie after a sign-in
 *    with the team's identity provider (or that `cloudflared access token -app=…` prints). It lasts
 *    the application's session duration, then has to be fetched again.
 *
 * Either one, or both, may be set. Every field defaults, for the same reason as [HostConfig]'s: the
 * whole map is decoded as one blob, and a field without a default would wipe it on upgrade.
 */
@Serializable
data class CloudflareAccessCredential(
    /** The service token's Client ID, e.g. `0123abcd….access`. */
    val clientId: String = "",
    /** The service token's Client Secret. */
    val clientSecret: String = "",
    /** An application token (the `CF_Authorization` value), from a sign-in or `cloudflared`. */
    val appToken: String = "",
    /**
     * The team's own session from the same browser sign-in: the `CF_Authorization` cookie of
     * `<team>.cloudflareaccess.com`. Kept only to fetch the next [appToken] when this one runs out,
     * without the browser (see [CloudflareAccessRenewal]); it goes to Access's login page and nowhere else.
     */
    val orgToken: String = "",
) {
    val hasServiceToken: Boolean get() = clientId.isNotBlank() && clientSecret.isNotBlank()
    val hasAppToken: Boolean get() = appToken.isNotBlank()
    val hasOrgToken: Boolean get() = orgToken.isNotBlank()

    /** An org token alone gets no request through, so it does not count. */
    val isEmpty: Boolean get() = !hasServiceToken && !hasAppToken

    /** When [appToken] stops being accepted, in epoch millis; null when there is none or it does not say. */
    val appTokenExpiresAt: Long? get() = if (hasAppToken) CloudflareAccess.tokenExpiry(appToken) else null

    /** Until when [appToken] can be renewed without the browser, in epoch millis; null when it cannot be or that is not said. */
    val orgTokenExpiresAt: Long? get() = if (hasAppToken && hasOrgToken) CloudflareAccess.tokenExpiry(orgToken) else null

    /** Whether [appToken] has run out, or is about to, and there is an [orgToken] to fetch the next one with. */
    fun needsRenewal(nowMs: Long): Boolean =
        hasAppToken && hasOrgToken && CloudflareAccess.isExpired(appToken, nowMs, CloudflareAccess.RENEW_AHEAD_MS)

    /** Never prints the secrets: this type ends up in logs by accident sooner or later. */
    override fun toString(): String =
        "CloudflareAccessCredential(clientId=${clientId.take(8)}…, secret=${if (clientSecret.isBlank()) "none" else "set"}, " +
            "appToken=${if (appToken.isBlank()) "none" else "set"}, orgToken=${if (orgToken.isBlank()) "none" else "set"})"
}

/** The rules for attaching a [CloudflareAccessCredential] to a request and spotting Access saying no. */
object CloudflareAccess {
    const val HEADER_CLIENT_ID: String = "CF-Access-Client-Id"
    const val HEADER_CLIENT_SECRET: String = "CF-Access-Client-Secret"

    /** The header `cloudflared access curl` sends an application token in. */
    const val HEADER_TOKEN: String = "cf-access-token"

    /** The cookie Access sets on the application's own domain after a sign-in. */
    const val COOKIE_NAME: String = "CF_Authorization"

    /** How long before its expiry an application token is renewed, so it never goes out on its last second. */
    const val RENEW_AHEAD_MS: Long = 60_000

    /** Where every Access sign-in page lives: `<team>.cloudflareaccess.com`. */
    private const val ACCESS_DOMAIN: String = "cloudflareaccess.com"

    /** The path Access serves its login and authorization steps under, on either domain. */
    private const val ACCESS_PATH: String = "/cdn-cgi/access/"

    private val json = Json { ignoreUnknownKeys = true }

    /**
     * The hostname a rule is stored under, from whatever was typed: a bare name, a URL, or a
     * `*.example.com` wildcard. Null when it is not a hostname.
     */
    fun normalizeHost(raw: String): String? {
        var text = raw.trim()
        if (text.isEmpty()) return null
        val wildcard = text.startsWith("*.")
        if (wildcard) text = text.removePrefix("*.")
        val parsed = parseHostInput(text) ?: return null
        val host = parsed.host.lowercase(Locale.ROOT).trimEnd('.')
        if (host.isEmpty() || host.startsWith('.') || ".." in host) return null
        if (!host.all { it.isLetterOrDigit() || it == '-' || it == '.' }) return null
        return if (wildcard) "*.$host" else host
    }

    /**
     * The credential for [host], or null.
     *
     * An exact entry wins; otherwise the most specific `*.` wildcard whose suffix [host] ends with.
     * A wildcard covers subdomains only, as Cloudflare's own do: `*.example.com` is not `example.com`.
     */
    fun lookup(rules: Map<String, CloudflareAccessCredential>, host: String): CloudflareAccessCredential? {
        if (rules.isEmpty()) return null
        val name = host.lowercase(Locale.ROOT).trimEnd('.')
        rules[name]?.let { return it.takeUnless(CloudflareAccessCredential::isEmpty) }
        return rules.entries
            .filter { (pattern, _) -> pattern.startsWith("*.") && name.endsWith(pattern.substring(1)) }
            .maxByOrNull { it.key.length }
            ?.value
            ?.takeUnless(CloudflareAccessCredential::isEmpty)
    }

    /** [request] with whatever [credential] carries attached. Headers already on it are replaced, not doubled. */
    fun authorize(request: Request, credential: CloudflareAccessCredential): Request {
        val builder = request.newBuilder()
        if (credential.hasServiceToken) {
            builder.header(HEADER_CLIENT_ID, credential.clientId.trim())
            builder.header(HEADER_CLIENT_SECRET, credential.clientSecret.trim())
        }
        if (credential.hasAppToken) {
            val token = credential.appToken.trim()
            builder.header(HEADER_TOKEN, token)
            // The cookie too: it is what a browser sends, so it is what every Access configuration
            // accepts. Merged into the harness session cookie the transport already set, never over it.
            builder.header("Cookie", mergeCookie(request.header("Cookie"), token))
        }
        return builder.build()
    }

    /**
     * [request] with no Cloudflare Access credential left on it: the three headers gone, and
     * `CF_Authorization` taken out of the cookie header while the harness's own cookies stay.
     */
    fun strip(request: Request): Request {
        val cookie = request.header("Cookie")
        val carries = request.header(HEADER_CLIENT_ID) != null || request.header(HEADER_CLIENT_SECRET) != null ||
            request.header(HEADER_TOKEN) != null || cookieParts(cookie).size != otherCookies(cookie).size
        if (!carries) return request
        val builder = request.newBuilder()
            .removeHeader(HEADER_CLIENT_ID)
            .removeHeader(HEADER_CLIENT_SECRET)
            .removeHeader(HEADER_TOKEN)
        val others = otherCookies(cookie)
        if (others.isEmpty()) builder.removeHeader("Cookie") else builder.header("Cookie", others.joinToString("; "))
        return builder.build()
    }

    /** [existing] cookie header with `CF_Authorization` set to [token], any older value of it dropped. */
    fun mergeCookie(existing: String?, token: String): String =
        (otherCookies(existing) + "$COOKIE_NAME=$token").joinToString("; ")

    private fun cookieParts(header: String?): List<String> =
        header.orEmpty().split(';').map(String::trim).filter(String::isNotEmpty)

    private fun otherCookies(header: String?): List<String> =
        cookieParts(header).filterNot { it.startsWith("$COOKIE_NAME=") }

    /** The `CF_Authorization` value in a cookie header (or `CookieManager.getCookie` string), if any. */
    fun tokenFromCookies(cookies: String?): String? = cookies.orEmpty()
        .split(';')
        .map(String::trim)
        .firstOrNull { it.startsWith("$COOKIE_NAME=") }
        ?.substringAfter('=')
        ?.takeIf(String::isNotBlank)

    /**
     * Whether [response] is Access turning the request away rather than the harness answering it.
     *
     * Access sends an unauthenticated request to `<team>.cloudflareaccess.com` with a redirect. A
     * client that follows redirects ends on that page; one that does not stops at the redirect itself.
     * Both are recognised, and the redirect chain is walked so neither depends on how many hops it took.
     */
    fun isChallenge(response: Response): Boolean {
        var current: Response? = response
        while (current != null) {
            val hop: Response = current
            if (isAccessUrl(hop.request.url.host, hop.request.url.encodedPath)) return true
            if (hop.code in 300..399) {
                val location = hop.header("Location")?.let { hop.request.url.resolve(it) }
                if (location != null && isAccessUrl(location.host, location.encodedPath)) return true
            }
            current = hop.priorResponse
        }
        return false
    }

    /** Whether [host] is one of Access's own: `<team>.cloudflareaccess.com`, the FedRAMP `.fed.` ones included. */
    fun isAccessDomain(host: String): Boolean {
        val name = host.lowercase(Locale.ROOT)
        return name == ACCESS_DOMAIN || name.endsWith(".$ACCESS_DOMAIN")
    }

    private fun isAccessUrl(host: String, path: String): Boolean =
        isAccessDomain(host) || path.startsWith(ACCESS_PATH + "login")

    /**
     * The answer a carrier gets instead of Access's sign-in page: [CLOUDFLARE_ACCESS_STATUS], which the
     * transport reports as a failure with its own wording, and a WebSocket upgrade as a refused handshake.
     */
    fun challengeResponse(request: Request, from: Response): Response = Response.Builder()
        .request(request)
        .protocol(from.protocol)
        .code(CLOUDFLARE_ACCESS_STATUS)
        .message("Cloudflare Access sign-in required")
        .header("Content-Type", "application/json")
        .body("""{"error":"cloudflare-access"}""".toResponseBody("application/json".toMediaType()))
        .build()

    /** [response], or the [challengeResponse] in its place (closing it) when it is Access saying no. */
    fun replaceChallenge(request: Request, response: Response): Response {
        if (!isChallenge(response)) return response
        val challenge = challengeResponse(request, response)
        response.close()
        return challenge
    }

    /**
     * The `exp` claim of an Access JWT, in epoch millis.
     *
     * Read without checking the signature: this is only to tell the user when to sign in again, and
     * Access itself is what decides whether the token is still good.
     */
    fun tokenExpiry(token: String): Long? = runCatching {
        val payload = token.trim().split('.').getOrNull(1) ?: return null
        val decoded = String(Base64.getUrlDecoder().decode(payload.padEnd((payload.length + 3) / 4 * 4, '=')), Charsets.UTF_8)
        json.parseToJsonElement(decoded).jsonObject["exp"]?.jsonPrimitive?.longOrNull?.times(1000)
    }.getOrNull()

    /** Whether [token] has an expiry and it has passed (with [skewMs] of slack). Unknown counts as not expired. */
    fun isExpired(token: String, nowMs: Long, skewMs: Long = 30_000): Boolean =
        tokenExpiry(token)?.let { it <= nowMs + skewMs } ?: false

    /** The `https://host/` a browser sign-in for [host] starts at, or null for a wildcard. */
    fun signInUrl(host: String): String? =
        if (host.startsWith("*.")) null else "https://$host/".toHttpUrlOrNull()?.toString()
}
