package com.labteto.dshmobile.ui.screens.connect

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.res.stringResource
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.labteto.dshmobile.R
import com.labteto.dshmobile.connection.CloudflareAccess
import com.labteto.dshmobile.ui.components.DsButton
import com.labteto.dshmobile.ui.components.DsButtonSize
import com.labteto.dshmobile.ui.components.DsButtonVariant
import com.labteto.dshmobile.ui.components.DsCard
import com.labteto.dshmobile.ui.screens.settings.BrowserLauncher
import com.labteto.dshmobile.ui.screens.settings.BrowserSignIn
import com.labteto.dshmobile.ui.screens.settings.BrowserSignInStatus
import com.labteto.dshmobile.ui.screens.settings.CloudflareAccessEntry
import com.labteto.dshmobile.ui.screens.settings.CloudflareAccessViewModel
import com.labteto.dshmobile.ui.screens.settings.CredentialLines
import com.labteto.dshmobile.ui.screens.settings.EditTarget
import com.labteto.dshmobile.ui.screens.settings.EditorDialog
import com.labteto.dshmobile.ui.theme.DsSpacing
import com.labteto.dshmobile.ui.theme.DsTheme
import com.labteto.dshmobile.ui.theme.DsType

/**
 * The Cloudflare tab's card: whether this phone can get through Cloudflare Access to the typed
 * hostname, and the two ways to make it so, the browser sign-in first.
 *
 * It lives in `:app` because the credentials and the browser sign-in do; the shared Connect screen
 * hosts it through its `cloudflareCard` slot, under the hostname field. It reads [host] as typed and
 * looks it up the way requests are matched, so a wildcard service token saved in Settings counts.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun CloudflareConnectCard(host: String, viewModel: CloudflareAccessViewModel = hiltViewModel()) {
    val colors = DsTheme.colors
    val rules by viewModel.rules.collectAsStateWithLifecycle()
    val signIn by viewModel.browserSignIn.collectAsStateWithLifecycle()
    var editing by remember { mutableStateOf<EditTarget?>(null) }

    BrowserLauncher(viewModel)
    // The status line below already says "signed in", so a finished sign-in needs no message of its own.
    LaunchedEffect(signIn) {
        if (signIn is BrowserSignIn.Done) viewModel.dismissBrowserSignIn()
    }

    val name = CloudflareAccess.normalizeHost(host)?.takeUnless { it.startsWith("*.") }
    val credential = name?.let { CloudflareAccess.lookup(rules, it) }?.takeUnless { it.isEmpty }

    DsCard {
        Text(stringResource(R.string.cf_access_title), style = DsType.std14Strong, color = colors.labelPrimary)
        when {
            name == null -> Text(stringResource(R.string.cf_access_connect_enter_host), style = DsType.caption11, color = colors.labelTertiary)
            credential == null -> Text(stringResource(R.string.cf_access_connect_status_none), style = DsType.caption11, color = colors.labelTertiary)
            else -> CredentialLines(credential)
        }
        val active = signIn?.takeUnless { it is BrowserSignIn.Done }
        if (active != null) {
            BrowserSignInStatus(
                state = active,
                onReopen = viewModel::reopenBrowser,
                onRetry = { viewModel.startBrowserSignIn(active.host) },
                onDismiss = viewModel::dismissBrowserSignIn,
            )
        } else {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(DsSpacing.small)) {
                DsButton(
                    stringResource(if (credential?.hasAppToken == true) R.string.cf_access_sign_in_again else R.string.cf_access_sign_in_browser),
                    { name?.let(viewModel::startBrowserSignIn) },
                    enabled = name != null,
                    size = DsButtonSize.Small,
                )
                DsButton(
                    stringResource(R.string.cf_access_connect_service_token),
                    {
                        val saved = name?.let { n -> rules[n]?.let { CloudflareAccessEntry(n, it) } }
                        editing = EditTarget(saved, name.orEmpty())
                    },
                    variant = DsButtonVariant.Outline,
                    size = DsButtonSize.Small,
                )
            }
        }
    }

    editing?.let { target ->
        EditorDialog(
            target = target,
            suggestions = emptyList(),
            onDismiss = { editing = null },
            onSave = { saved, credentialToSave, thenSignIn ->
                viewModel.save(saved, target.entry?.host, credentialToSave) {
                    editing = null
                    if (thenSignIn) viewModel.startBrowserSignIn(saved)
                }
            },
        )
    }
}
