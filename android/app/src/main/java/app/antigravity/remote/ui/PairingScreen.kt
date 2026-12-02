package app.antigravity.remote.ui

import android.Manifest
import android.annotation.SuppressLint
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import android.view.inputmethod.EditorInfo
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.BatteryChargingFull
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ContentPaste
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.NotificationsActive
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.Modifier
import androidx.compose.ui.autofill.AutofillNode
import androidx.compose.ui.autofill.AutofillType
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.layout.boundsInWindow
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.platform.InterceptPlatformTextInput
import androidx.compose.ui.platform.LocalAutofill
import androidx.compose.ui.platform.LocalAutofillTree
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.platform.PlatformTextInputMethodRequest
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.PlatformImeOptions
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import app.antigravity.remote.R
import app.antigravity.remote.data.ClipboardPayloadKind
import app.antigravity.remote.data.DiscoveryBundleParser
import app.antigravity.remote.ui.theme.LocalEditorialPalette
import app.antigravity.remote.viewmodel.DeviceLimitPromptUi
import app.antigravity.remote.viewmodel.DiscoveryProbeState
import com.google.android.gms.common.ConnectionResult
import com.google.android.gms.common.GoogleApiAvailability
import com.google.android.gms.common.moduleinstall.InstallStatusListener
import com.google.android.gms.common.moduleinstall.ModuleInstall
import com.google.android.gms.common.moduleinstall.ModuleInstallClient
import com.google.android.gms.common.moduleinstall.ModuleInstallRequest
import com.google.android.gms.common.moduleinstall.ModuleInstallStatusUpdate
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.codescanner.GmsBarcodeScanner
import com.google.mlkit.vision.codescanner.GmsBarcodeScannerOptions
import com.google.mlkit.vision.codescanner.GmsBarcodeScanning
import java.util.concurrent.atomic.AtomicBoolean

@Composable
private fun rememberReliabilityStatus(refreshTick: Int = 0): Pair<Boolean, Boolean> {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    var batteryExempt by remember(refreshTick) { mutableStateOf(isIgnoringBatteryOptimizations(context)) }
    var hasNotifPermission by remember(refreshTick) { mutableStateOf(hasPostNotificationsPermission(context)) }

    DisposableEffect(lifecycleOwner, context) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                batteryExempt = isIgnoringBatteryOptimizations(context)
                hasNotifPermission = hasPostNotificationsPermission(context)
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }
    return batteryExempt to hasNotifPermission
}

/**
 * Streamlined 2-Mode Sign-In & Pairing Screen (v1.0.2, FLAG_SECURE enforced by MainActivity):
 * - Mode A (`hasDiscoveryBundle && !forceQrMode`): 1-field Personal Password login with Android Autofill,
 *   incognito IME, optional fingerprint unlock checkbox, concise "Войти" / "Sign in" button,
 *   and 1-tap "Scan QR instead" switch.
 * - Mode B (`!hasDiscoveryBundle || forceQrMode`): 2-step guide + primary QR scanner CTA (accepts both
 *   `ag2://` and `arl-loc://`) + 1-tap smart clipboard paste with immediate clipboard clear.
 */
@OptIn(ExperimentalComposeUiApi::class)
@Composable
fun PairingScreen(
    isPairing: Boolean,
    pairingStatus: String? = null,
    pairingError: String?,
    hasDiscoveryBundle: Boolean = false,
    forceQrMode: Boolean = false,
    discoveryProbeState: DiscoveryProbeState = DiscoveryProbeState.IDLE,
    loginRateLimitRemainingSec: Int = 0,
    deviceLimitPrompt: DeviceLimitPromptUi? = null,
    canUseBiometrics: Boolean = false,
    permissionRefreshTick: Int = 0,
    onZeroQrLogin: (passwordChars: CharArray, enableBiometrics: Boolean) -> Unit = { c, _ -> c.fill('\u0000') },
    onConfirmReplaceOldest: () -> Unit = {},
    onDismissDeviceLimit: () -> Unit = {},
    onRefreshLaptopProbe: () -> Unit = {},
    onSetForceQrMode: (Boolean) -> Unit = {},
    onImportLocatorUri: (String) -> Unit = {},
    onScanResult: (String) -> Unit,
    onCancelPairing: () -> Unit,
    onClearPairingError: () -> Unit = {},
    onRequestNotificationPermission: () -> Unit,
    onSensitiveUiChanged: (Boolean) -> Unit = {},
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val hostContext = LocalView.current.context
    val editorial = LocalEditorialPalette.current
    val latestOnSensitiveUiChanged by rememberUpdatedState(onSensitiveUiChanged)
    var passwordInput by remember { mutableStateOf("") }
    var passwordVisible by remember { mutableStateOf(false) }
    var isQrScannerOpen by remember { mutableStateOf(false) }
    var isPreparingScanner by remember { mutableStateOf(false) }
    val activeInstallListener = remember {
        mutableStateOf<Pair<ModuleInstallClient, InstallStatusListener>?>(null)
    }
    var enableBiometricsAfterLogin by remember(canUseBiometrics) { mutableStateOf(canUseBiometrics) }

    var scannerMessage by remember { mutableStateOf<String?>(null) }

    val (batteryExempt, hasNotifPermission) = rememberReliabilityStatus(permissionRefreshTick)
    val needsNotifPerm = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && !hasNotifPermission
    val showPasswordMode = hasDiscoveryBundle && !forceQrMode

    LaunchedEffect(showPasswordMode, passwordVisible, isQrScannerOpen) {
        latestOnSensitiveUiChanged((showPasswordMode && passwordVisible) || isQrScannerOpen)
    }

    // Clear all sensitive input state & unregister any pending GMS ModuleInstall listener on leave (ONB-01)
    DisposableEffect(Unit) {
        onDispose {
            activeInstallListener.value?.let { (client, listener) ->
                runCatching { client.unregisterListener(listener) }
            }
            activeInstallListener.value = null
            isPreparingScanner = false
            passwordInput = ""
            passwordVisible = false
            isQrScannerOpen = false
            latestOnSensitiveUiChanged(false)
        }
    }

    val submitZeroQrPassword: () -> Unit = {
        val rawChars = passwordInput.toCharArray()
        passwordInput = ""
        passwordVisible = false
        clearClipboardBestEffort(context)
        if (rawChars.isNotEmpty()) {
            onZeroQrLogin(rawChars, enableBiometricsAfterLogin && canUseBiometrics)
        } else {
            rawChars.fill('\u0000')
        }
    }

    val clipboardEmptyMessage = stringResource(R.string.pairing_clipboard_empty)
    val clipboardCorruptedKeyMessage = stringResource(R.string.pairing_clipboard_corrupted_key)
    val scannerLoadingText = stringResource(R.string.pairing_scanner_loading)
    val scannerUnavailableText = stringResource(R.string.pairing_scanner_unavailable)
    val scannerGmsMissingText = stringResource(R.string.pairing_scanner_gms_missing)
    val scannerEmptyText = stringResource(R.string.pairing_scanner_empty)

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp, vertical = 24.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp, Alignment.CenterVertically)
    ) {
        if (showPasswordMode) {
            // =====================================================================
            // Mode A — Personal Password & Auto-Discovery
            // =====================================================================
            Column(
                modifier = Modifier.fillMaxWidth(),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = editorial.accentSoft,
                    border = BorderStroke(1.dp, editorial.borderStrong),
                    modifier = Modifier.size(52.dp)
                ) {
                    Box(contentAlignment = Alignment.Center) {
                        Text("✦", fontSize = 26.sp, color = editorial.accent)
                    }
                }
                Text(
                    text = stringResource(R.string.app_name),
                    style = MaterialTheme.typography.titleMedium.copy(fontSize = 21.sp),
                    fontWeight = FontWeight.Bold,
                    color = editorial.text
                )

                val pillDotColor = when (discoveryProbeState) {
                    DiscoveryProbeState.READY -> editorial.green
                    DiscoveryProbeState.SEARCHING, DiscoveryProbeState.IDLE -> editorial.honey
                    DiscoveryProbeState.OFFLINE -> editorial.danger
                }
                val pillBgColor = when (discoveryProbeState) {
                    DiscoveryProbeState.READY -> editorial.greenSoft
                    DiscoveryProbeState.SEARCHING, DiscoveryProbeState.IDLE -> editorial.honeySoft
                    DiscoveryProbeState.OFFLINE -> editorial.dangerSoft
                }
                val pillText = when (discoveryProbeState) {
                    DiscoveryProbeState.READY -> stringResource(R.string.pairing_mode_a_online)
                    DiscoveryProbeState.SEARCHING, DiscoveryProbeState.IDLE -> stringResource(R.string.pairing_mode_a_searching)
                    DiscoveryProbeState.OFFLINE -> stringResource(R.string.pairing_mode_a_offline)
                }
                Surface(
                    onClick = { if (!isPairing) onRefreshLaptopProbe() },
                    shape = RoundedCornerShape(999.dp),
                    color = pillBgColor
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 5.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Box(
                            modifier = Modifier
                                .size(7.dp)
                                .clip(CircleShape)
                                .background(pillDotColor)
                        )
                        Text(
                            text = pillText,
                            style = MaterialTheme.typography.labelMedium,
                            color = pillDotColor,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                }
            }

            Surface(
                shape = RoundedCornerShape(22.dp),
                color = editorial.surface,
                border = BorderStroke(1.dp, editorial.borderStrong),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(
                            text = stringResource(R.string.pairing_password_label),
                            style = MaterialTheme.typography.labelMedium,
                            color = editorial.textMuted
                        )
                        Surface(
                            shape = RoundedCornerShape(999.dp),
                            color = editorial.surface2
                        ) {
                            Text(
                                text = stringResource(R.string.pairing_autofill_badge),
                                style = MaterialTheme.typography.labelSmall.copy(fontSize = 10.5.sp),
                                color = editorial.textFaint,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp)
                            )
                        }
                    }

                    // Masked Password Input with Android Password Autofill + IME_FLAG_NO_PERSONALIZED_LEARNING
                    val autofill = LocalAutofill.current
                    val autofillTree = LocalAutofillTree.current
                    val passwordAutofillNode = remember {
                        AutofillNode(
                            autofillTypes = listOf(AutofillType.Password),
                            onFill = { filled -> passwordInput = filled }
                        )
                    }
                    DisposableEffect(autofillTree, passwordAutofillNode) {
                        autofillTree += passwordAutofillNode
                        onDispose {
                            autofillTree.children.remove(passwordAutofillNode.id)
                        }
                    }

                    InterceptPlatformTextInput(
                        interceptor = { request, nextHandler ->
                            val hardenedRequest = PlatformTextInputMethodRequest { outAttributes ->
                                request.createInputConnection(outAttributes).also {
                                    outAttributes.imeOptions =
                                        outAttributes.imeOptions or EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
                                }
                            }
                            nextHandler.startInputMethod(hardenedRequest)
                        }
                    ) {
                        OutlinedTextField(
                            value = passwordInput,
                            onValueChange = { passwordInput = it },
                            placeholder = { Text(stringResource(R.string.pairing_password_placeholder)) },
                            leadingIcon = {
                                Icon(
                                    imageVector = Icons.Rounded.Key,
                                    contentDescription = null,
                                    modifier = Modifier.size(19.dp)
                                )
                            },
                            trailingIcon = {
                                IconButton(
                                    onClick = { passwordVisible = !passwordVisible },
                                    enabled = !isPairing
                                ) {
                                    Icon(
                                        imageVector = if (passwordVisible) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                        contentDescription = stringResource(
                                            if (passwordVisible) R.string.pairing_hide_password else R.string.pairing_show_password
                                        )
                                    )
                                }
                            },
                            visualTransformation = if (passwordVisible) VisualTransformation.None else PasswordVisualTransformation(),
                            keyboardOptions = KeyboardOptions(
                                keyboardType = KeyboardType.Password,
                                autoCorrectEnabled = false,
                                imeAction = ImeAction.Done,
                                platformImeOptions = PlatformImeOptions("nm")
                            ),
                            keyboardActions = KeyboardActions(
                                onDone = {
                                    if (!isPairing && loginRateLimitRemainingSec == 0 && passwordInput.isNotEmpty()) {
                                        submitZeroQrPassword()
                                    }
                                }
                            ),
                            singleLine = true,
                            enabled = !isPairing,
                            shape = RoundedCornerShape(14.dp),
                            modifier = Modifier
                                .fillMaxWidth()
                                .onGloballyPositioned { coords ->
                                    passwordAutofillNode.boundingBox = coords.boundsInWindow()
                                }
                                .onFocusChanged { focusState ->
                                    autofill?.let { manager ->
                                        if (focusState.isFocused) {
                                            manager.requestAutofillForNode(passwordAutofillNode)
                                        } else {
                                            manager.cancelAutofillForNode(passwordAutofillNode)
                                        }
                                    }
                                }
                        )
                    }

                    // Biometric quick unlock opt-in checkbox
                    if (canUseBiometrics) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(10.dp))
                                .clickable(enabled = !isPairing) {
                                    enableBiometricsAfterLogin = !enableBiometricsAfterLogin
                                }
                                .padding(vertical = 2.dp)
                        ) {
                            Checkbox(
                                checked = enableBiometricsAfterLogin,
                                onCheckedChange = { if (!isPairing) enableBiometricsAfterLogin = it },
                                enabled = !isPairing
                            )
                            Text(
                                text = stringResource(R.string.pairing_biometrics_checkbox),
                                style = MaterialTheme.typography.bodySmall,
                                color = editorial.textMuted
                            )
                        }
                    }

                    // Concise Primary Sign-In Button: strictly "Войти" (RU) / "Sign in" (EN)
                    val rateLimited = loginRateLimitRemainingSec > 0
                    val countdownText = formatCountdownLocalized(loginRateLimitRemainingSec, context)
                    Button(
                        onClick = submitZeroQrPassword,
                        enabled = !isPairing && !rateLimited && passwordInput.isNotEmpty(),
                        shape = RoundedCornerShape(14.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = editorial.accent,
                            contentColor = editorial.accentFg
                        ),
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(52.dp)
                    ) {
                        if (isPairing) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(19.dp),
                                strokeWidth = 2.dp,
                                color = editorial.accentFg
                            )
                            Spacer(modifier = Modifier.width(10.dp))
                            Text(
                                text = pairingStatus?.ifBlank { null } ?: stringResource(R.string.pairing_verifying_e2ee),
                                style = MaterialTheme.typography.labelLarge
                            )
                        } else if (rateLimited) {
                            Text(
                                text = stringResource(R.string.pairing_rate_limit_pause, countdownText),
                                fontWeight = FontWeight.SemiBold
                            )
                        } else {
                            Text(
                                text = stringResource(R.string.pairing_sign_in_btn),
                                style = MaterialTheme.typography.labelLarge,
                                fontWeight = FontWeight.SemiBold
                            )
                        }
                    }

                    if (isPairing) {
                        TextButton(
                            onClick = {
                                passwordInput = ""
                                passwordVisible = false
                                clearClipboardBestEffort(context)
                                onCancelPairing()
                            },
                            modifier = Modifier.align(Alignment.CenterHorizontally)
                        ) {
                            Text(stringResource(R.string.action_cancel), style = MaterialTheme.typography.labelMedium)
                        }
                    }

                    // DEVICE_LIMIT confirmation card
                    if (deviceLimitPrompt != null) {
                        Surface(
                            shape = RoundedCornerShape(14.dp),
                            color = editorial.honeySoft,
                            border = BorderStroke(1.dp, editorial.honeyBorder),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(
                                modifier = Modifier.padding(14.dp),
                                verticalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                Text(
                                    text = stringResource(R.string.pairing_device_limit_title, deviceLimitPrompt.maxDevices),
                                    style = MaterialTheme.typography.titleSmall,
                                    color = editorial.text
                                )
                                Text(
                                    text = stringResource(
                                        R.string.pairing_device_limit_body,
                                        deviceLimitPrompt.oldestDeviceName.ifBlank { stringResource(R.string.pairing_device_default) }
                                    ),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = editorial.textMuted
                                )
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    OutlinedButton(
                                        onClick = onDismissDeviceLimit,
                                        enabled = !isPairing,
                                        shape = RoundedCornerShape(12.dp),
                                        modifier = Modifier.weight(1f)
                                    ) {
                                        Text(stringResource(R.string.action_cancel))
                                    }
                                    Button(
                                        onClick = onConfirmReplaceOldest,
                                        enabled = !isPairing,
                                        shape = RoundedCornerShape(12.dp),
                                        colors = ButtonDefaults.buttonColors(
                                            containerColor = editorial.accent,
                                            contentColor = editorial.accentFg
                                        ),
                                        modifier = Modifier.weight(1.3f)
                                    ) {
                                        Text(stringResource(R.string.pairing_device_replace_btn), fontWeight = FontWeight.SemiBold)
                                    }
                                }
                            }
                        }
                    }

                    // Error banner
                    if (!pairingError.isNullOrBlank() && deviceLimitPrompt == null) {
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = editorial.dangerSoft,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(
                                modifier = Modifier.padding(12.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Text(
                                    text = pairingError,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = editorial.danger
                                )
                                if (discoveryProbeState == DiscoveryProbeState.OFFLINE) {
                                    OutlinedButton(
                                        onClick = onRefreshLaptopProbe,
                                        enabled = !isPairing,
                                        shape = RoundedCornerShape(10.dp),
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Icon(
                                            imageVector = Icons.Rounded.Refresh,
                                            contentDescription = null,
                                            modifier = Modifier.size(16.dp)
                                        )
                                        Spacer(modifier = Modifier.width(6.dp))
                                        Text(stringResource(R.string.pairing_retry_probe))
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // 1-tap fallback to QR mode
            TextButton(
                onClick = {
                    passwordInput = ""
                    passwordVisible = false
                    scannerMessage = null
                    onSetForceQrMode(true)
                },
                enabled = !isPairing,
                modifier = Modifier.align(Alignment.CenterHorizontally)
            ) {
                Text(
                    text = stringResource(R.string.pairing_scan_qr_instead),
                    style = MaterialTheme.typography.labelLarge,
                    color = editorial.textMuted
                )
            }
        } else {
            // =====================================================================
            // Mode B — 1-Step QR / Smart Clipboard Paste Onboarding
            // =====================================================================
            Column(
                modifier = Modifier.fillMaxWidth(),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = editorial.accentSoft,
                    border = BorderStroke(1.dp, editorial.borderStrong),
                    modifier = Modifier.size(52.dp)
                ) {
                    Box(contentAlignment = Alignment.Center) {
                        Text("✦", fontSize = 26.sp, color = editorial.accent)
                    }
                }
                Text(
                    text = stringResource(R.string.app_name),
                    style = MaterialTheme.typography.titleMedium.copy(fontSize = 21.sp),
                    fontWeight = FontWeight.Bold,
                    color = editorial.text
                )
                Text(
                    text = stringResource(R.string.pairing_mode_b_subtitle),
                    style = MaterialTheme.typography.bodySmall.copy(fontSize = 13.sp),
                    color = editorial.textMuted,
                    textAlign = TextAlign.Center
                )
            }

            Surface(
                shape = RoundedCornerShape(22.dp),
                color = editorial.surface,
                border = BorderStroke(1.dp, editorial.borderStrong),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    // Clean 2-Step Guide Box
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = editorial.bg,
                        border = BorderStroke(1.dp, editorial.border),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            PairingStepRow(number = "1", text = stringResource(R.string.pairing_step_1))
                            PairingStepRow(number = "2", text = stringResource(R.string.pairing_step_2))
                        }
                    }

                    // Primary CTA: Scan QR from PC (accepts both ag2:// and arl-loc://)
                    Button(
                        onClick = {
                            if (isPairing || isPreparingScanner) return@Button
                            scannerMessage = null
                            onClearPairingError()
                            launchGoogleQrScanner(
                                hostContext = hostContext,
                                loadingMsg = scannerLoadingText,
                                loadingProgressFormat = { pct ->
                                    context.getString(R.string.pairing_scanner_loading_pct, pct)
                                },
                                unavailableMsg = scannerUnavailableText,
                                gmsMissingMsg = scannerGmsMissingText,
                                emptyMsg = scannerEmptyText,
                                formatError = { reason -> context.getString(R.string.pairing_scanner_error, reason) },
                                onStatus = { scannerMessage = it },
                                onPreparingChanged = { isPreparingScanner = it },
                                onScannerOpenChanged = { isQrScannerOpen = it },
                                onListenerCreated = { client, listener ->
                                    activeInstallListener.value?.let { (prevClient, prevListener) ->
                                        runCatching { prevClient.unregisterListener(prevListener) }
                                    }
                                    activeInstallListener.value = client to listener
                                },
                                onListenerCleared = { activeInstallListener.value = null },
                                onScanned = { raw ->
                                    scannerMessage = null
                                    onScanResult(raw)
                                }
                            )
                        },
                        enabled = !isPairing && !isPreparingScanner,
                        shape = RoundedCornerShape(14.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = editorial.accent,
                            contentColor = editorial.accentFg
                        ),
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(52.dp)
                    ) {
                        if (isPairing || isPreparingScanner) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(20.dp),
                                strokeWidth = 2.dp,
                                color = editorial.accentFg
                            )
                            Spacer(modifier = Modifier.width(10.dp))
                            Text(
                                text = if (isPreparingScanner) {
                                    scannerMessage?.ifBlank { null } ?: scannerLoadingText
                                } else {
                                    pairingStatus?.ifBlank { null } ?: stringResource(R.string.pairing_key_exchange)
                                }
                            )
                        } else {
                            Icon(
                                imageVector = Icons.Rounded.QrCodeScanner,
                                contentDescription = null,
                                modifier = Modifier.size(20.dp)
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(
                                text = stringResource(R.string.pairing_scan_qr_btn),
                                style = MaterialTheme.typography.labelLarge,
                                fontWeight = FontWeight.SemiBold
                            )
                        }
                    }

                    // Secondary CTA: 1-Tap Smart Paste from Clipboard (ONB-03: clears ONLY when content is an actual key!)
                    Surface(
                        onClick = {
                            scannerMessage = null
                            onClearPairingError()
                            val rawClip = peekClipboardText(context)
                            when (val kind = DiscoveryBundleParser.classifyClipboardPayload(rawClip)) {
                                is ClipboardPayloadKind.SetupUri -> {
                                    clearClipboardBestEffort(context)
                                    onScanResult(kind.rawUri)
                                }
                                is ClipboardPayloadKind.LocatorUri -> {
                                    clearClipboardBestEffort(context)
                                    onImportLocatorUri(kind.canonicalJson)
                                }
                                is ClipboardPayloadKind.InvalidKey -> {
                                    clearClipboardBestEffort(context)
                                    scannerMessage = clipboardCorruptedKeyMessage
                                }
                                ClipboardPayloadKind.Unknown -> {
                                    // Preserve user's unrelated clipboard text!
                                    scannerMessage = clipboardEmptyMessage
                                }
                            }
                        },
                        enabled = !isPairing,
                        shape = RoundedCornerShape(14.dp),
                        color = editorial.surface2,
                        border = BorderStroke(1.dp, editorial.borderStrong),
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(48.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxSize(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.Center
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.ContentPaste,
                                contentDescription = null,
                                tint = editorial.text,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(
                                text = stringResource(R.string.pairing_paste_clipboard_btn),
                                style = MaterialTheme.typography.labelLarge,
                                color = editorial.text,
                                fontWeight = FontWeight.SemiBold
                            )
                        }
                    }

                    if (isPairing) {
                        TextButton(
                            onClick = {
                                clearClipboardBestEffort(context)
                                onCancelPairing()
                            },
                            modifier = Modifier.align(Alignment.CenterHorizontally)
                        ) {
                            Text(stringResource(R.string.action_cancel), style = MaterialTheme.typography.labelMedium)
                        }
                    }

                    if (!scannerMessage.isNullOrBlank()) {
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = editorial.honeySoft,
                            border = BorderStroke(1.dp, editorial.honeyBorder),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                text = scannerMessage!!,
                                style = MaterialTheme.typography.bodySmall,
                                color = editorial.honey,
                                modifier = Modifier.padding(10.dp)
                            )
                        }
                    }

                    if (!pairingError.isNullOrBlank()) {
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = editorial.dangerSoft,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                text = pairingError,
                                style = MaterialTheme.typography.bodySmall,
                                color = editorial.danger,
                                modifier = Modifier.padding(12.dp)
                            )
                        }
                    }

                    // Direct switch back to Mode A when locator bundle is already configured
                    if (hasDiscoveryBundle) {
                        TextButton(
                            onClick = {
                                scannerMessage = null
                                onSetForceQrMode(false)
                            },
                            enabled = !isPairing,
                            modifier = Modifier.align(Alignment.CenterHorizontally)
                        ) {
                            Text(
                                text = stringResource(R.string.pairing_have_password_btn),
                                style = MaterialTheme.typography.labelMedium,
                                color = editorial.textMuted
                            )
                        }
                    }
                }
            }
        }

        // Conditional Background Reliability Card (shown ONLY when an action is still needed)
        if (!batteryExempt || needsNotifPerm) {
            ReliabilityHelpersCard(
                batteryExempt = batteryExempt,
                hasNotifPermission = hasNotifPermission,
                onRequestBatteryExemption = { openBatteryOptimizationExemption(context) },
                onRequestNotificationPermission = onRequestNotificationPermission
            )
        }
    }
}

@Composable
private fun PairingStepRow(number: String, text: String) {
    val editorial = LocalEditorialPalette.current
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.Top,
        horizontalArrangement = Arrangement.spacedBy(9.dp)
    ) {
        Surface(
            shape = CircleShape,
            color = editorial.accentSoft,
            modifier = Modifier.size(20.dp)
        ) {
            Box(contentAlignment = Alignment.Center) {
                Text(
                    text = number,
                    style = MaterialTheme.typography.labelSmall.copy(fontSize = 11.5.sp),
                    fontWeight = FontWeight.Bold,
                    color = editorial.accent
                )
            }
        }
        Text(
            text = text,
            style = MaterialTheme.typography.bodySmall.copy(fontSize = 13.sp, lineHeight = 18.sp),
            color = editorial.text,
            modifier = Modifier.weight(1f)
        )
    }
}

private fun formatCountdownLocalized(totalSec: Int, context: Context): String {
    val safe = totalSec.coerceAtLeast(1)
    val mins = safe / 60
    val secs = safe % 60
    return if (mins > 0) {
        String.format("%d:%02d", mins, secs)
    } else {
        context.getString(R.string.countdown_seconds, secs)
    }
}

private fun peekClipboardText(context: Context): String? {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return null
    return runCatching {
        val clip = cm.primaryClip ?: return@runCatching null
        if (clip.itemCount <= 0) return@runCatching null
        clip.getItemAt(0).coerceToText(context)?.toString()?.trim()
    }.getOrNull()
}

private fun clearClipboardBestEffort(context: Context) {
    runCatching {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            cm.clearPrimaryClip()
        } else {
            cm.setPrimaryClip(ClipData.newPlainText("", ""))
        }
    }
}

@Composable
fun ReliabilityHelpersCard(
    batteryExempt: Boolean,
    hasNotifPermission: Boolean,
    onRequestBatteryExemption: () -> Unit,
    onRequestNotificationPermission: () -> Unit,
    modifier: Modifier = Modifier
) {
    val editorial = LocalEditorialPalette.current
    Surface(
        shape = RoundedCornerShape(18.dp),
        color = editorial.surface,
        border = BorderStroke(1.dp, editorial.border),
        modifier = modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Text(
                text = stringResource(R.string.pairing_bg_card_title),
                style = MaterialTheme.typography.titleSmall,
                color = editorial.text
            )
            Text(
                text = stringResource(R.string.pairing_bg_card_body),
                style = MaterialTheme.typography.bodySmall,
                color = editorial.textMuted
            )

            OutlinedButton(
                onClick = onRequestBatteryExemption,
                enabled = !batteryExempt,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Icon(
                    imageVector = if (batteryExempt) Icons.Rounded.CheckCircle else Icons.Rounded.BatteryChargingFull,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp)
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    stringResource(
                        if (batteryExempt) R.string.pairing_battery_exempt_on else R.string.pairing_battery_exempt_off
                    )
                )
            }

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && !hasNotifPermission) {
                OutlinedButton(
                    onClick = onRequestNotificationPermission,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(
                        imageVector = Icons.Rounded.NotificationsActive,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(stringResource(R.string.settings_allow_notifications))
                }
            }
        }
    }
}

private fun launchGoogleQrScanner(
    hostContext: Context,
    loadingMsg: String,
    loadingProgressFormat: (Int) -> String,
    unavailableMsg: String,
    gmsMissingMsg: String,
    emptyMsg: String,
    formatError: (String) -> String,
    onStatus: (String?) -> Unit,
    onPreparingChanged: (Boolean) -> Unit,
    onScannerOpenChanged: (Boolean) -> Unit = {},
    onListenerCreated: (ModuleInstallClient, InstallStatusListener) -> Unit = { _, _ -> },
    onListenerCleared: () -> Unit = {},
    onScanned: (String) -> Unit
) {
    val gmsStatus = runCatching {
        GoogleApiAvailability.getInstance().isGooglePlayServicesAvailable(hostContext)
    }.getOrDefault(ConnectionResult.SERVICE_MISSING)
    if (gmsStatus != ConnectionResult.SUCCESS) {
        onPreparingChanged(false)
        onScannerOpenChanged(false)
        onStatus(gmsMissingMsg)
        return
    }

    val options = GmsBarcodeScannerOptions.Builder()
        .setBarcodeFormats(Barcode.FORMAT_QR_CODE)
        .enableAutoZoom()
        .build()

    val scanner = GmsBarcodeScanning.getClient(hostContext, options)
    val moduleInstallClient = ModuleInstall.getClient(hostContext)
    val scanLaunched = AtomicBoolean(false)
    onPreparingChanged(true)

    fun launchOnce() {
        if (scanLaunched.compareAndSet(false, true)) {
            onPreparingChanged(false)
            onStatus(null)
            startQrScan(scanner, emptyMsg, formatError, onStatus, onScannerOpenChanged, onScanned)
        }
    }

    moduleInstallClient.areModulesAvailable(scanner)
        .addOnSuccessListener { availResp ->
            if (availResp.areModulesAvailable()) {
                launchOnce()
                return@addOnSuccessListener
            }

            onStatus(loadingMsg)
            lateinit var listener: InstallStatusListener
            listener = InstallStatusListener { update ->
                val state = update.installState
                val progress = update.progressInfo
                if (state == ModuleInstallStatusUpdate.InstallState.STATE_DOWNLOADING &&
                    progress != null &&
                    progress.totalBytesToDownload > 0L
                ) {
                    val pct = ((progress.bytesDownloaded * 100L) / progress.totalBytesToDownload)
                        .toInt()
                        .coerceIn(0, 100)
                    onStatus(loadingProgressFormat(pct))
                }
                when (state) {
                    ModuleInstallStatusUpdate.InstallState.STATE_COMPLETED -> {
                        runCatching { moduleInstallClient.unregisterListener(listener) }
                        onListenerCleared()
                        launchOnce()
                    }
                    ModuleInstallStatusUpdate.InstallState.STATE_FAILED,
                    ModuleInstallStatusUpdate.InstallState.STATE_CANCELED -> {
                        runCatching { moduleInstallClient.unregisterListener(listener) }
                        onListenerCleared()
                        onPreparingChanged(false)
                        onScannerOpenChanged(false)
                        onStatus(
                            if (state == ModuleInstallStatusUpdate.InstallState.STATE_CANCELED) null
                            else unavailableMsg
                        )
                    }
                }
            }
            onListenerCreated(moduleInstallClient, listener)

            val installReq = ModuleInstallRequest.newBuilder()
                .addApi(scanner)
                .setListener(listener)
                .build()

            moduleInstallClient.installModules(installReq)
                .addOnSuccessListener { installResp ->
                    if (installResp.areModulesAlreadyInstalled()) {
                        runCatching { moduleInstallClient.unregisterListener(listener) }
                        onListenerCleared()
                        launchOnce()
                    }
                    // Otherwise wait for InstallStatusListener STATE_COMPLETED before launching startQrScan()!
                }
                .addOnFailureListener {
                    runCatching { moduleInstallClient.unregisterListener(listener) }
                    onListenerCleared()
                    onPreparingChanged(false)
                    onScannerOpenChanged(false)
                    onStatus(unavailableMsg)
                }
        }
        .addOnFailureListener {
            launchOnce()
        }
}

private fun startQrScan(
    scanner: GmsBarcodeScanner,
    emptyMsg: String,
    formatError: (String) -> String,
    onStatus: (String?) -> Unit,
    onScannerOpenChanged: (Boolean) -> Unit,
    onScanned: (String) -> Unit
) {
    onScannerOpenChanged(true)
    scanner.startScan()
        .addOnSuccessListener { barcode ->
            onScannerOpenChanged(false)
            val raw = barcode.rawValue
            if (raw.isNullOrBlank()) {
                onStatus(emptyMsg)
            } else {
                onScanned(raw)
            }
        }
        .addOnCanceledListener {
            onScannerOpenChanged(false)
            onStatus(null)
        }
        .addOnFailureListener { err ->
            onScannerOpenChanged(false)
            onStatus(formatError(err.localizedMessage ?: "Play Services"))
        }
}

fun isIgnoringBatteryOptimizations(context: Context): Boolean {
    val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return false
    return pm.isIgnoringBatteryOptimizations(context.packageName)
}

@SuppressLint("BatteryLife")
fun openBatteryOptimizationExemption(context: Context) {
    val direct = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
        data = Uri.parse("package:${context.packageName}")
        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    }
    val launched = runCatching { context.startActivity(direct) }.isSuccess
    if (!launched) {
        val fallback = Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        runCatching { context.startActivity(fallback) }
    }
}

fun hasPostNotificationsPermission(context: Context): Boolean {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return true
    return ContextCompat.checkSelfPermission(
        context,
        Manifest.permission.POST_NOTIFICATIONS
    ) == PackageManager.PERMISSION_GRANTED
}
