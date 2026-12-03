package com.labteto.dshmobile.connection

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import com.labteto.dshmobile.core.wire.WireJson
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.builtins.MapSerializer
import kotlinx.serialization.builtins.serializer
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Cloudflare Access credentials, one per hostname, encrypted at rest.
 *
 * A service token secret is a credential for reaching a machine whose agent runs commands, so it is
 * kept the way [RelayCredentialStore] keeps a relay device token: AES-GCM under a key that never
 * leaves the `AndroidKeyStore`, ciphertext in the app's DataStore. The whole map is one blob, so the
 * hostnames a user protects are not readable either.
 *
 * Read synchronously by [CloudflareAccessInterceptor] on OkHttp's threads, so the decrypted map is
 * kept in memory once loaded and every write replaces it. A credential saved here applies to the next
 * request, including the connection loop's next reconnect, with nothing else to restart.
 */
@Singleton
class CloudflareAccessStore @Inject constructor(
    private val dataStore: DataStore<Preferences>,
) {
    private val serializer = MapSerializer(String.serializer(), CloudflareAccessCredential.serializer())
    private val box = KeystoreSecretBox(ALIAS)
    private val lock = Mutex()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    /** Null until the first load finishes. */
    private val snapshot = MutableStateFlow<Map<String, CloudflareAccessCredential>?>(null)

    /** Every saved hostname and what it holds, for the settings page. */
    val entries: Flow<Map<String, CloudflareAccessCredential>> = snapshot.filterNotNull()

    init {
        scope.launch { ensureLoaded() }
    }

    /**
     * The credential for [host], for a request about to go out. Blocking only on the very first
     * request of the process, and only if it beats the load started at construction.
     */
    fun credentialFor(host: String): CloudflareAccessCredential? {
        val rules = snapshot.value ?: runBlocking { ensureLoaded() }
        return CloudflareAccess.lookup(rules, host)
    }

    /** What is saved under exactly [host], no wildcard consulted: where a browser sign-in's tokens live. */
    fun savedFor(host: String): CloudflareAccessCredential? = (snapshot.value ?: runBlocking { ensureLoaded() })[host]

    /** Save [credential] for [host] (already normalized), replacing what was there. An empty one removes it. */
    suspend fun put(host: String, credential: CloudflareAccessCredential) = update { current ->
        if (credential.isEmpty) current - host else current + (host to credential)
    }

    /**
     * Save what a browser sign-in for [host] brought back, the application token and the org token that
     * renews it, in place of any earlier sign-in's. A service token beside them stays.
     */
    suspend fun putSignIn(host: String, appToken: String, orgToken: String) = update { current ->
        val next = (current[host] ?: CloudflareAccessCredential()).copy(appToken = appToken.trim(), orgToken = orgToken.trim())
        if (next.isEmpty) current - host else current + (host to next)
    }

    /**
     * Put a renewed application token in place, if [host] still holds the sign-in it was renewed from
     * (the same [orgToken]): one removed or replaced meanwhile stays as the user left it. Whether it was
     * put. Blocking, for [CloudflareAccessRenewal] on OkHttp's threads.
     */
    fun saveRenewal(host: String, orgToken: String, appToken: String): Boolean = runBlocking {
        var applied = false
        update { current ->
            val held = current[host]
            if (held == null || held.orgToken != orgToken) {
                current
            } else {
                applied = true
                current + (host to held.copy(appToken = appToken.trim()))
            }
        }
        applied
    }

    suspend fun remove(host: String) = update { it - host }

    suspend fun clear() = update { emptyMap() }

    private suspend fun update(transform: (Map<String, CloudflareAccessCredential>) -> Map<String, CloudflareAccessCredential>) {
        lock.withLock {
            val next = transform(snapshot.value ?: read())
            val blob = withContext(Dispatchers.Default) { box.encrypt(WireJson.encodeToString(serializer, next)) }
            dataStore.edit { it[KEY] = blob }
            snapshot.value = next
        }
    }

    private suspend fun ensureLoaded(): Map<String, CloudflareAccessCredential> = lock.withLock {
        snapshot.value ?: read().also { snapshot.value = it }
    }

    /**
     * What DataStore holds, decrypted. A blob that will not decrypt (the Keystore key was invalidated
     * by a restore or by removing every screen lock) reads as empty, as a relay token does: the user
     * has to enter the credentials again, and there is no other choice to offer.
     */
    private suspend fun read(): Map<String, CloudflareAccessCredential> {
        val blob = dataStore.data.first()[KEY] ?: return emptyMap()
        return withContext(Dispatchers.Default) {
            runCatching { WireJson.decodeFromString(serializer, box.decrypt(blob)) }.getOrDefault(emptyMap())
        }
    }

    private companion object {
        val KEY = stringPreferencesKey("cloudflare_access_json")
        const val ALIAS = "dsh_cloudflare_access"
    }
}

/**
 * AES-GCM under an `AndroidKeyStore` key named [alias], generated on first use, with the IV carried in
 * front of the ciphertext. The same scheme [RelayCredentialStore] writes out for itself.
 *
 * No user authentication on the key, for the same reason: the connection is re-established in the
 * background while the screen is locked.
 */
internal class KeystoreSecretBox(private val alias: String) {
    fun encrypt(plain: String): String {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, secretKey())
        val body = cipher.doFinal(plain.toByteArray(Charsets.UTF_8))
        val encoder = Base64.getEncoder()
        return encoder.encodeToString(cipher.iv) + SEPARATOR + encoder.encodeToString(body)
    }

    fun decrypt(blob: String): String {
        val parts = blob.split(SEPARATOR)
        if (parts.size != 2) throw GeneralSecurityException("malformed credential blob")
        val decoder = Base64.getDecoder()
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, secretKey(), GCMParameterSpec(TAG_BITS, decoder.decode(parts[0])))
        return String(cipher.doFinal(decoder.decode(parts[1])), Charsets.UTF_8)
    }

    private fun secretKey(): SecretKey {
        val keyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }
        (keyStore.getEntry(alias, null) as? KeyStore.SecretKeyEntry)?.let { return it.secretKey }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER)
        generator.init(
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setUserAuthenticationRequired(false)
                .build(),
        )
        return generator.generateKey()
    }

    private companion object {
        const val PROVIDER = "AndroidKeyStore"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val TAG_BITS = 128
        const val SEPARATOR = ":"
    }
}
