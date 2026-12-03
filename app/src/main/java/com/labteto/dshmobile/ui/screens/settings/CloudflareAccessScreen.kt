package com.labteto.dshmobile.ui.screens.settings

import android.annotation.SuppressLint
import android.webkit.CookieManager
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.viewinterop.AndroidView
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.ViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import com.labteto.dshmobile.R
import com.labteto.dshmobile.connection.CloudflareAccess
import com.labteto.dshmobile.connection.CloudflareAccessCredential
import com.labteto.dshmobile.connection.CloudflareAccessStore
import com.labteto.dshmobile.connection.HostsStore
import com.labteto.dshmobile.ui.components.DsButton
import com.labteto.dshmobile.ui.components.DsButtonSize
import com.labteto.dshmobile.ui.components.DsButtonVariant
import com.labteto.dshmobile.ui.components.DsCard
import com.labteto.dshmobile.ui.components.DsDialog
import com.labteto.dshmobile.ui.components.DsFullScreenDialog
import com.labteto.dshmobile.ui.components.DsIconButton
import com.labteto.dshmobile.ui.components.DsTextField
import com.labteto.dshmobile.ui.components.DsToastHost
import com.labteto.dshmobile.ui.components.SectionHeader
import com.labteto.dshmobile.ui.components.clickable
import com.labteto.dshmobile.ui.components.rememberDsHaptics
import com.labteto.dshmobile.ui.components.rememberDsToast
import com.labteto.dshmobile.ui.screens.main.ConfirmDialog
import com.labteto.dshmobile.ui.screens.main.FeatureAction
import com.labteto.dshmobile.ui.screens.main.FeaturePage
import com.labteto.dshmobile.ui.theme.DsShapes
import com.labteto.dshmobile.ui.theme.DsSpacing
import com.labteto.dshmobile.ui.theme.DsTheme
import com.labteto.dshmobile.ui.theme.DsType
import dagger.hilt.android.lifecycle.HiltViewModel
import java.text.DateFormat
import java.util.Date
import javax.inject.Inject
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

/** One saved hostname, as the page lists it. */
data class CloudflareAccessEntry(val host: String, val credential: CloudflareAccessCredential)

@HiltViewModel
class CloudflareAccessViewModel @Inject constructor(
    private val store: CloudflareAccessStore,
    hostsStore: HostsStore,
) : ViewModel() {
    val entries: StateFlow<List<CloudflareAccessEntry>> = store.entries
        .map { saved -> saved.entries.sortedBy { it.key }.map { CloudflareAccessEntry(it.key, it.value) } }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    /**
     * HTTPS hostnames the app has already tried, offered as one-tap fills: a tunnel hostname is
     * almost always one of them, because connecting and being turned away is how people get here.
     */
    val suggestions: StateFlow<List<String>> = combine(hostsStore.hosts, store.entries) { hosts, saved ->
        hosts.asSequence()
            .filter { it.useTls && !it.isLoopback }
            .mapNotNull { CloudflareAccess.normalizeHost(it.host) }
            .filter { it !in saved && it.any(Char::isLetter) }
            .distinct()
            .toList()
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    fun save(host: String, previousHost: String?, credential: CloudflareAccessCredential, onDone: () -> Unit) {
        viewModelScope.launch {
            if (previousHost != null && previousHost != host) store.remove(previousHost)
            store.put(host, credential)
            onDone()
        }
    }

    fun saveAppToken(host: String, token: String, onDone: () -> Unit) {
        viewModelScope.launch {
            store.putAppToken(host, token)
            onDone()
        }
    }

    fun remove(host: String, onDone: () -> Unit) {
        viewModelScope.launch {
            store.remove(host)
            onDone()
        }
    }
}

/** The row in Settings › Connection that opens the page. */
@Composable
fun CloudflareAccessRow(onOpen: () -> Unit, viewModel: CloudflareAccessViewModel = hiltViewModel()) {
    val colors = DsTheme.colors
    val haptics = rememberDsHaptics()
    val entries by viewModel.entries.collectAsStateWithLifecycle()
    Row(
        Modifier
            .fillMaxWidth()
            .heightIn(min = DsSpacing.touchTarget)
            .clip(DsShapes.row)
            .clickable(role = Role.Button) {
                haptics.tap()
                onOpen()
            },
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f)) {
            Text(stringResource(R.string.cf_access_title), style = DsType.std14, color = colors.labelSecondary)
            Text(stringResource(R.string.cf_access_entry_summary), style = DsType.caption11, color = colors.labelTertiary)
        }
        if (entries.isNotEmpty()) {
            Text(entries.size.toString(), style = DsType.caption11, color = colors.labelTertiary)
            Spacer(Modifier.width(DsSpacing.xsmall))
        }
        Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, null, tint = colors.labelTertiary)
    }
}

/** What the editor dialog is open on: a new hostname, or an existing one. */
private data class EditTarget(val entry: CloudflareAccessEntry?, val prefillHost: String = "")

/**
 * Cloudflare Access: the hostnames this device sends Access credentials to, and what it sends.
 *
 * Reachable without a connection — it has to be, since a harness behind Access cannot be connected
 * to until something is saved here.
 */
@Composable
fun CloudflareAccessScreen(onClose: () -> Unit, viewModel: CloudflareAccessViewModel = hiltViewModel()) {
    val colors = DsTheme.colors
    val entries by viewModel.entries.collectAsStateWithLifecycle()
    val suggestions by viewModel.suggestions.collectAsStateWithLifecycle()
    val toast = rememberDsToast()
    var editing by remember { mutableStateOf<EditTarget?>(null) }
    var signingIn by remember { mutableStateOf<String?>(null) }
    var confirmRemove by remember { mutableStateOf<String?>(null) }
    val savedText = stringResource(R.string.cf_access_saved)
    val removedText = stringResource(R.string.cf_access_removed)
    val signedInFormat = stringResource(R.string.cf_access_signed_in)

    FeaturePage(
        title = stringResource(R.string.cf_access_title),
        subtitle = stringResource(R.string.cf_access_intro),
        onClose = onClose,
        footer = { DsToastHost(toast, modifier = Modifier.fillMaxWidth()) },
    ) {
        if (entries.isEmpty()) {
            Text(stringResource(R.string.cf_access_empty), style = DsType.std14, color = colors.labelTertiary)
        }
        entries.forEach { entry ->
            EntryCard(
                entry = entry,
                onEdit = { editing = EditTarget(entry) },
                onSignIn = { signingIn = entry.host },
                onRemove = { confirmRemove = entry.host },
            )
            Spacer(Modifier.height(DsSpacing.small))
        }
        FeatureAction(stringResource(R.string.cf_access_add), variant = DsButtonVariant.Primary) {
            editing = EditTarget(null, suggestions.firstOrNull().orEmpty())
        }
        Spacer(Modifier.height(DsSpacing.medium))
        SectionHeader(stringResource(R.string.cf_access_help_title))
        Text(stringResource(R.string.cf_access_help_body), style = DsType.caption11, color = colors.labelTertiary)
    }

    editing?.let { target ->
        EditorDialog(
            target = target,
            suggestions = suggestions,
            onDismiss = { editing = null },
            onSave = { host, credential, thenSignIn ->
                viewModel.save(host, target.entry?.host, credential) {
                    editing = null
                    if (thenSignIn) signingIn = host else toast.second(savedText)
                }
            },
        )
    }

    signingIn?.let { host ->
        CloudflareAccessSignIn(
            host = host,
            onToken = { token ->
                signingIn = null
                viewModel.saveAppToken(host, token) { toast.second(signedInFormat.format(host)) }
            },
            onClose = { signingIn = null },
        )
    }

    confirmRemove?.let { host ->
        ConfirmDialog(
            title = stringResource(R.string.cf_access_remove_confirm_title, host),
            body = stringResource(R.string.cf_access_remove_confirm_body),
            confirmLabel = stringResource(R.string.cf_access_remove),
            onDismiss = { confirmRemove = null },
            onConfirm = {
                confirmRemove = null
                viewModel.remove(host) { toast.second(removedText) }
            },
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun EntryCard(
    entry: CloudflareAccessEntry,
    onEdit: () -> Unit,
    onSignIn: () -> Unit,
    onRemove: () -> Unit,
) {
    val colors = DsTheme.colors
    val credential = entry.credential
    val wildcard = entry.host.startsWith("*.")
    DsCard {
        Text(entry.host, style = DsType.std14Strong, color = colors.labelPrimary, maxLines = 1, overflow = TextOverflow.Ellipsis)
        if (credential.hasServiceToken) {
            Text(
                stringResource(R.string.cf_access_method_service_token, credential.clientId.take(12) + "…"),
                style = DsType.caption11,
                color = colors.labelTertiary,
            )
        }
        if (credential.hasAppToken) {
            val expiresAt = credential.appTokenExpiresAt
            val expired = expiresAt != null && expiresAt <= System.currentTimeMillis()
            val text = when {
                expiresAt == null -> stringResource(R.string.cf_access_method_app_token_no_expiry)
                expired -> stringResource(R.string.cf_access_method_app_token_expired, formatTime(expiresAt))
                else -> stringResource(R.string.cf_access_method_app_token, formatTime(expiresAt))
            }
            Text(text, style = DsType.caption11, color = if (expired) colors.warnLabel else colors.labelTertiary)
        }
        FlowRow(horizontalArrangement = Arrangement.spacedBy(DsSpacing.small)) {
            DsButton(stringResource(R.string.cf_access_edit), onEdit, variant = DsButtonVariant.Outline, size = DsButtonSize.Small)
            if (!wildcard) {
                DsButton(
                    stringResource(if (credential.hasAppToken) R.string.cf_access_sign_in_again else R.string.cf_access_sign_in),
                    onSignIn,
                    variant = DsButtonVariant.Outline,
                    size = DsButtonSize.Small,
                )
            }
            DsButton(stringResource(R.string.cf_access_remove), onRemove, variant = DsButtonVariant.Ghost, size = DsButtonSize.Small)
        }
    }
}

private fun formatTime(epochMs: Long): String =
    DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(epochMs))

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun EditorDialog(
    target: EditTarget,
    suggestions: List<String>,
    onDismiss: () -> Unit,
    onSave: (host: String, credential: CloudflareAccessCredential, thenSignIn: Boolean) -> Unit,
) {
    val colors = DsTheme.colors
    val existing = target.entry?.credential ?: CloudflareAccessCredential()
    var host by remember { mutableStateOf(target.entry?.host ?: target.prefillHost) }
    var clientId by remember { mutableStateOf(existing.clientId) }
    var clientSecret by remember { mutableStateOf(existing.clientSecret) }
    var appToken by remember { mutableStateOf(existing.appToken) }
    var problem by remember { mutableStateOf<Int?>(null) }

    val normalized = CloudflareAccess.normalizeHost(host)
    val wildcard = normalized?.startsWith("*.") == true
    fun attempt(thenSignIn: Boolean) {
        val name = normalized
        val credential = CloudflareAccessCredential(clientId.trim(), clientSecret.trim(), appToken.trim())
        problem = when {
            name == null -> R.string.cf_access_host_invalid
            thenSignIn && name.startsWith("*.") -> R.string.cf_access_wildcard_no_sign_in
            !thenSignIn && credential.isEmpty -> R.string.cf_access_nothing_entered
            (clientId.isBlank()) != (clientSecret.isBlank()) -> R.string.cf_access_service_token_incomplete
            else -> null
        }
        if (problem == null && name != null) onSave(name, credential, thenSignIn)
    }

    DsDialog(
        title = target.entry?.let { stringResource(R.string.cf_access_editor_title_edit, it.host) }
            ?: stringResource(R.string.cf_access_add),
        onDismiss = onDismiss,
        body = {
            Column(verticalArrangement = Arrangement.spacedBy(DsSpacing.small)) {
                FieldLabel(stringResource(R.string.cf_access_field_host))
                DsTextField(
                    value = host,
                    onValueChange = { host = it; problem = null },
                    placeholder = stringResource(R.string.cf_access_field_host_hint),
                    keyboardType = KeyboardType.Uri,
                )
                val offered = suggestions.filter { it != normalized }
                if (offered.isNotEmpty()) {
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(DsSpacing.xsmall)) {
                        offered.take(4).forEach { suggestion ->
                            DsButton(suggestion, { host = suggestion; problem = null }, variant = DsButtonVariant.Ghost, size = DsButtonSize.Small)
                        }
                    }
                }

                SectionHeader(stringResource(R.string.cf_access_section_service_token))
                Text(stringResource(R.string.cf_access_service_token_hint), style = DsType.caption11, color = colors.labelTertiary)
                FieldLabel(stringResource(R.string.cf_access_field_client_id))
                DsTextField(value = clientId, onValueChange = { clientId = it; problem = null }, placeholder = "xxxxxxxx.access")
                FieldLabel(stringResource(R.string.cf_access_field_client_secret))
                SecretField(clientSecret, { clientSecret = it; problem = null })

                SectionHeader(stringResource(R.string.cf_access_section_app_token))
                Text(stringResource(R.string.cf_access_app_token_hint), style = DsType.caption11, color = colors.labelTertiary)
                FieldLabel(stringResource(R.string.cf_access_field_app_token))
                SecretField(appToken, { appToken = it; problem = null })

                problem?.let { Text(stringResource(it), style = DsType.caption11, color = colors.warnLabel) }
            }
        },
        actions = {
            DsButton(stringResource(R.string.common_cancel), onDismiss, variant = DsButtonVariant.Ghost, size = DsButtonSize.Small)
            if (!wildcard) {
                DsButton(stringResource(R.string.cf_access_save_and_sign_in), { attempt(thenSignIn = true) }, variant = DsButtonVariant.Outline, size = DsButtonSize.Small)
            }
            DsButton(stringResource(R.string.cf_access_save), { attempt(thenSignIn = false) }, size = DsButtonSize.Small)
        },
    )
}

@Composable
private fun FieldLabel(text: String) {
    Text(text, style = DsType.label12, color = DsTheme.colors.labelTertiary, modifier = Modifier.padding(top = DsSpacing.xsmall))
}

/** A single-line field for a secret, hidden until asked for, styled as [DsTextField]. */
@Composable
private fun SecretField(value: String, onValueChange: (String) -> Unit) {
    val colors = DsTheme.colors
    var shown by remember { mutableStateOf(false) }
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        modifier = Modifier.fillMaxWidth(),
        singleLine = true,
        visualTransformation = if (shown) VisualTransformation.None else PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false),
        trailingIcon = {
            IconButton(onClick = { shown = !shown }) {
                Icon(
                    if (shown) Icons.Filled.VisibilityOff else Icons.Filled.Visibility,
                    contentDescription = stringResource(if (shown) R.string.cf_access_hide else R.string.cf_access_show),
                    tint = colors.labelTertiary,
                )
            }
        },
        shape = DsShapes.control,
        textStyle = DsType.body15.copy(color = colors.labelPrimary),
        colors = OutlinedTextFieldDefaults.colors(
            focusedContainerColor = colors.bgLayer2,
            unfocusedContainerColor = colors.bgLayer2,
            focusedBorderColor = colors.accent,
            unfocusedBorderColor = colors.borderL2,
            cursorColor = colors.accent,
            focusedTextColor = colors.labelPrimary,
            unfocusedTextColor = colors.labelPrimary,
        ),
    )
}

/**
 * Sign in to Access for [host] in a WebView and hand back the application token.
 *
 * The page starts at the harness's own address, which Access sends to the team's sign-in page; once
 * the identity provider is done, Access sets `CF_Authorization` on [host] and the harness's web UI
 * loads. That cookie is the token. Any older one for [host] is cleared first, so "Sign in again" after
 * a token was revoked cannot simply pick the revoked one back up. The team domain's own session is
 * kept, so signing in again is usually one tap.
 *
 * The cookie stays in the WebView's jar too, so the in-app Browser tab can reach the same hostname.
 */
@SuppressLint("SetJavaScriptEnabled")
@Composable
internal fun CloudflareAccessSignIn(host: String, onToken: (String) -> Unit, onClose: () -> Unit) {
    val colors = DsTheme.colors
    val url = remember(host) { CloudflareAccess.signInUrl(host) }
    val deliver by rememberUpdatedState(onToken)
    var loading by remember { mutableStateOf(true) }
    var delivered by remember { mutableStateOf(false) }
    if (url == null) {
        // A wildcard has no single page to sign in at; the editor never offers it, so this is only a guard.
        LaunchedEffect(Unit) { onClose() }
        return
    }
    DsFullScreenDialog(onDismissRequest = onClose) {
        Row(
            Modifier.fillMaxWidth().padding(horizontal = DsSpacing.small, vertical = DsSpacing.xsmall),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            DsIconButton(
                icon = Icons.AutoMirrored.Filled.ArrowBack,
                contentDescription = stringResource(R.string.common_back),
                onClick = onClose,
                tint = colors.labelPrimary,
            )
            Spacer(Modifier.width(DsSpacing.small))
            Column(Modifier.weight(1f)) {
                Text(stringResource(R.string.cf_access_signin_title), style = DsType.std14Strong, color = colors.labelPrimary)
                Text(host, style = DsType.caption11, color = colors.labelTertiary, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        }
        if (loading) LinearProgressIndicator(Modifier.fillMaxWidth(), color = colors.accent)
        Text(
            stringResource(R.string.cf_access_signin_hint),
            style = DsType.caption11,
            color = colors.labelTertiary,
            modifier = Modifier.padding(horizontal = DsSpacing.comfortable, vertical = DsSpacing.xsmall),
        )
        AndroidView(
            modifier = Modifier.weight(1f).fillMaxWidth(),
            factory = { context ->
                WebView(context).apply {
                    settings.javaScriptEnabled = true
                    settings.domStorageEnabled = true
                    val cookies = CookieManager.getInstance()
                    cookies.setAcceptCookie(true)
                    cookies.setAcceptThirdPartyCookies(this, true)
                    fun check() {
                        if (delivered) return
                        val token = CloudflareAccess.tokenFromCookies(cookies.getCookie(url)) ?: return
                        if (CloudflareAccess.isExpired(token, System.currentTimeMillis())) return
                        delivered = true
                        cookies.flush()
                        deliver(token)
                    }
                    webViewClient = object : WebViewClient() {
                        override fun onPageFinished(view: WebView?, url: String?) {
                            loading = false
                            check()
                        }

                        override fun doUpdateVisitedHistory(view: WebView?, url: String?, isReload: Boolean) {
                            check()
                        }
                    }
                    // Both spellings: Access may have set the cookie host-only or with a Domain.
                    cookies.setCookie(url, "${CloudflareAccess.COOKIE_NAME}=; Max-Age=0; Path=/") {
                        cookies.setCookie(url, "${CloudflareAccess.COOKIE_NAME}=; Max-Age=0; Path=/; Domain=$host") {
                            loadUrl(url)
                        }
                    }
                }
            },
            onRelease = { view ->
                view.stopLoading()
                view.destroy()
            },
        )
    }
}
