package com.labteto.dshmobile.ui.screens.settings

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.Intent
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
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.core.net.toUri
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.ViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import com.labteto.dshmobile.R
import com.labteto.dshmobile.connection.CloudflareAccess
import com.labteto.dshmobile.connection.CloudflareAccessBrowserLogin
import com.labteto.dshmobile.connection.CloudflareAccessCredential
import com.labteto.dshmobile.connection.CloudflareAccessStore
import com.labteto.dshmobile.connection.CloudflareAccessWebViews
import com.labteto.dshmobile.connection.HostsStore
import com.labteto.dshmobile.ui.components.DsButton
import com.labteto.dshmobile.ui.components.DsButtonSize
import com.labteto.dshmobile.ui.components.DsButtonVariant
import com.labteto.dshmobile.ui.components.DsCard
import com.labteto.dshmobile.ui.components.DsDialog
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
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

/** One saved hostname, as the page lists it. */
data class CloudflareAccessEntry(val host: String, val credential: CloudflareAccessCredential)

/** Where a sign-in in the phone's own browser stands. One at a time, for one hostname. */
sealed interface BrowserSignIn {
    val host: String

    /** Asking the hostname which Access application guards it. */
    data class Starting(override val host: String) : BrowserSignIn

    /** The browser is open on [url]; Cloudflare hands the token over once the user is through. */
    data class Waiting(override val host: String, val url: String) : BrowserSignIn

    data class Failed(override val host: String, val problem: BrowserSignInProblem) : BrowserSignIn

    /** The token is saved. The screen says so once, then dismisses it. */
    data class Done(override val host: String) : BrowserSignIn
}

enum class BrowserSignInProblem { NotBehindAccess, Unreachable, TimedOut, Rejected, NoBrowser }

@HiltViewModel
class CloudflareAccessViewModel @Inject constructor(
    private val store: CloudflareAccessStore,
    hostsStore: HostsStore,
    private val login: CloudflareAccessBrowserLogin,
) : ViewModel() {
    val entries: StateFlow<List<CloudflareAccessEntry>> = store.entries
        .map { saved -> saved.entries.sortedBy { it.key }.map { CloudflareAccessEntry(it.key, it.value) } }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    /** Every saved rule, so a hostname can be looked up the way requests are, wildcards included. */
    val rules: StateFlow<Map<String, CloudflareAccessCredential>> = store.entries
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyMap())

    private val signIn = MutableStateFlow<BrowserSignIn?>(null)
    val browserSignIn: StateFlow<BrowserSignIn?> = signIn.asStateFlow()

    private val browserRequests = Channel<String>(Channel.CONFLATED)

    /** Addresses to open in the browser, each once; [BrowserLauncher] opens them. */
    val openInBrowser: Flow<String> = browserRequests.receiveAsFlow()

    private var signInJob: Job? = null

    /**
     * Sign in to Access for [host] (normalized, not a wildcard) in the phone's browser, the way
     * `cloudflared access login` does, and save the application token that comes back.
     *
     * Kept in the view model, not the screen: the screen is in the background while the browser is
     * up, and the wait has to outlive that.
     */
    fun startBrowserSignIn(host: String) {
        signInJob?.cancel()
        signIn.value = BrowserSignIn.Starting(host)
        signInJob = viewModelScope.launch {
            signIn.value = try {
                val attempt = login.begin(login.discover(host))
                signIn.value = BrowserSignIn.Waiting(host, attempt.signInUrl)
                browserRequests.trySend(attempt.signInUrl)
                val tokens = login.await(attempt)
                // The org token too: with it the app token is renewed when it runs out, without the browser.
                store.putSignIn(host, tokens.appToken, tokens.orgToken)
                CloudflareAccessWebViews.share(host, tokens.appToken)
                BrowserSignIn.Done(host)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                BrowserSignIn.Failed(host, problemOf(e))
            }
        }
    }

    /** Open the sign-in page again, for someone who closed the tab before finishing. */
    fun reopenBrowser() {
        (signIn.value as? BrowserSignIn.Waiting)?.let { browserRequests.trySend(it.url) }
    }

    /** Nothing on the phone could open the page; waiting for it would only time out. */
    fun browserUnavailable() {
        val current = signIn.value ?: return
        signInJob?.cancel()
        signInJob = null
        signIn.value = BrowserSignIn.Failed(current.host, BrowserSignInProblem.NoBrowser)
    }

    /** Stop waiting (or forget a finished or failed sign-in). */
    fun dismissBrowserSignIn() {
        signInJob?.cancel()
        signInJob = null
        signIn.value = null
    }

    private fun problemOf(e: Exception): BrowserSignInProblem =
        when ((e as? CloudflareAccessBrowserLogin.LoginException)?.failure) {
            CloudflareAccessBrowserLogin.Failure.NOT_BEHIND_ACCESS -> BrowserSignInProblem.NotBehindAccess
            CloudflareAccessBrowserLogin.Failure.UNREACHABLE -> BrowserSignInProblem.Unreachable
            CloudflareAccessBrowserLogin.Failure.TIMED_OUT -> BrowserSignInProblem.TimedOut
            CloudflareAccessBrowserLogin.Failure.REJECTED, null -> BrowserSignInProblem.Rejected
        }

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
internal data class EditTarget(val entry: CloudflareAccessEntry?, val prefillHost: String = "")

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
    val signIn by viewModel.browserSignIn.collectAsStateWithLifecycle()
    val toast = rememberDsToast()
    var editing by remember { mutableStateOf<EditTarget?>(null) }
    var confirmRemove by remember { mutableStateOf<String?>(null) }
    val savedText = stringResource(R.string.cf_access_saved)
    val removedText = stringResource(R.string.cf_access_removed)
    val signedInFormat = stringResource(R.string.cf_access_signed_in)

    BrowserLauncher(viewModel)
    LaunchedEffect(signIn) {
        val done = signIn as? BrowserSignIn.Done ?: return@LaunchedEffect
        toast.second(signedInFormat.format(done.host))
        viewModel.dismissBrowserSignIn()
    }

    FeaturePage(
        title = stringResource(R.string.cf_access_title),
        subtitle = stringResource(R.string.cf_access_intro),
        onClose = onClose,
        footer = { DsToastHost(toast, modifier = Modifier.fillMaxWidth()) },
    ) {
        signIn?.takeIf { it !is BrowserSignIn.Done }?.let { active ->
            DsCard {
                Text(active.host, style = DsType.std14Strong, color = colors.labelPrimary, maxLines = 1, overflow = TextOverflow.Ellipsis)
                BrowserSignInStatus(
                    state = active,
                    onReopen = viewModel::reopenBrowser,
                    onRetry = { viewModel.startBrowserSignIn(active.host) },
                    onDismiss = viewModel::dismissBrowserSignIn,
                )
            }
            Spacer(Modifier.height(DsSpacing.small))
        }
        if (entries.isEmpty()) {
            Text(stringResource(R.string.cf_access_empty), style = DsType.std14, color = colors.labelTertiary)
        }
        entries.forEach { entry ->
            EntryCard(
                entry = entry,
                onEdit = { editing = EditTarget(entry) },
                onSignIn = { viewModel.startBrowserSignIn(entry.host) },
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
                    if (thenSignIn) viewModel.startBrowserSignIn(host) else toast.second(savedText)
                }
            },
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
        CredentialLines(credential)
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

/** What [credential] holds: a service token, a sign-in and until when, each on its own line. */
@Composable
internal fun CredentialLines(credential: CloudflareAccessCredential) {
    val colors = DsTheme.colors
    if (credential.hasServiceToken) {
        Text(
            stringResource(R.string.cf_access_method_service_token, credential.clientId.take(12) + "…"),
            style = DsType.caption11,
            color = colors.labelTertiary,
        )
    }
    if (credential.hasAppToken) {
        val now = System.currentTimeMillis()
        val expiresAt = credential.appTokenExpiresAt
        val expired = expiresAt != null && expiresAt <= now
        // A browser sign-in renews itself for as long as the team session it came with lasts.
        val renewsUntil = credential.orgTokenExpiresAt?.takeIf { it > now }
        val text = when {
            expiresAt == null -> stringResource(R.string.cf_access_method_app_token_no_expiry)
            expired && renewsUntil != null -> stringResource(R.string.cf_access_method_app_token_renewing, formatTime(expiresAt))
            expired -> stringResource(R.string.cf_access_method_app_token_expired, formatTime(expiresAt))
            else -> stringResource(R.string.cf_access_method_app_token, formatTime(expiresAt))
        }
        val warn = expired && renewsUntil == null
        Text(text, style = DsType.caption11, color = if (warn) colors.warnLabel else colors.labelTertiary)
        if (renewsUntil != null) {
            Text(
                stringResource(R.string.cf_access_method_renews_until, formatTime(renewsUntil)),
                style = DsType.caption11,
                color = colors.labelTertiary,
            )
        }
    }
}

private fun formatTime(epochMs: Long): String =
    DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(epochMs))

/**
 * Opens each sign-in page [viewModel] asks for in the phone's browser, while the calling screen is
 * showing. A real browser, not a web view: identity providers such as Google refuse to sign in inside
 * an embedded one, and the browser usually has the user's session already.
 */
@Composable
internal fun BrowserLauncher(viewModel: CloudflareAccessViewModel) {
    val context = LocalContext.current
    LaunchedEffect(viewModel, context) {
        viewModel.openInBrowser.collect { url ->
            val intent = Intent(Intent.ACTION_VIEW, url.toUri()).addCategory(Intent.CATEGORY_BROWSABLE)
            if (context !is Activity) intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            try {
                context.startActivity(intent)
            } catch (e: ActivityNotFoundException) {
                viewModel.browserUnavailable()
            }
        }
    }
}

/** A browser sign-in in progress or failed, with what can be done about it. [BrowserSignIn.Done] shows nothing. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun BrowserSignInStatus(
    state: BrowserSignIn,
    onReopen: () -> Unit,
    onRetry: () -> Unit,
    onDismiss: () -> Unit,
) {
    val colors = DsTheme.colors
    when (state) {
        is BrowserSignIn.Starting, is BrowserSignIn.Waiting -> {
            LinearProgressIndicator(Modifier.fillMaxWidth(), color = colors.accent)
            Text(
                if (state is BrowserSignIn.Waiting) {
                    stringResource(R.string.cf_access_browser_waiting)
                } else {
                    stringResource(R.string.cf_access_browser_starting, state.host)
                },
                style = DsType.caption11,
                color = colors.labelTertiary,
            )
            FlowRow(horizontalArrangement = Arrangement.spacedBy(DsSpacing.small)) {
                if (state is BrowserSignIn.Waiting) {
                    DsButton(stringResource(R.string.cf_access_browser_reopen), onReopen, variant = DsButtonVariant.Outline, size = DsButtonSize.Small)
                }
                DsButton(stringResource(R.string.common_cancel), onDismiss, variant = DsButtonVariant.Ghost, size = DsButtonSize.Small)
            }
        }
        is BrowserSignIn.Failed -> {
            val text = when (state.problem) {
                BrowserSignInProblem.NotBehindAccess -> stringResource(R.string.cf_access_browser_failed_not_access, state.host)
                BrowserSignInProblem.Unreachable -> stringResource(R.string.cf_access_browser_failed_unreachable, state.host)
                BrowserSignInProblem.TimedOut -> stringResource(R.string.cf_access_browser_failed_timeout)
                BrowserSignInProblem.Rejected -> stringResource(R.string.cf_access_browser_failed_rejected)
                BrowserSignInProblem.NoBrowser -> stringResource(R.string.cf_access_browser_no_browser)
            }
            Text(text, style = DsType.caption11, color = colors.warnLabel)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(DsSpacing.small)) {
                DsButton(stringResource(R.string.common_retry), onRetry, variant = DsButtonVariant.Outline, size = DsButtonSize.Small)
                DsButton(stringResource(R.string.common_close), onDismiss, variant = DsButtonVariant.Ghost, size = DsButtonSize.Small)
            }
        }
        is BrowserSignIn.Done -> Unit
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun EditorDialog(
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
        // The org token belongs to the sign-in it came with: it stays while that token does, and goes
        // when the token is cleared or replaced by hand, so a renewal never undoes the edit.
        val credential = existing.copy(clientId = clientId.trim(), clientSecret = clientSecret.trim(), appToken = appToken.trim())
            .let { if (it.appToken == existing.appToken) it else it.copy(orgToken = "") }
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
