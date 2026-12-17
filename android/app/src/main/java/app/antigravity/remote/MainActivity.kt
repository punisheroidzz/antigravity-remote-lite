package app.antigravity.remote

import android.Manifest
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.view.WindowManager
import androidx.activity.compose.BackHandler
import androidx.activity.compose.LocalActivityResultRegistryOwner
import androidx.activity.compose.LocalOnBackPressedDispatcherOwner
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Menu
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DrawerValue
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalDrawerSheet
import androidx.compose.material3.ModalNavigationDrawer
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberDrawerState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.core.content.IntentCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.antigravity.remote.data.ProjectSummaryDto
import app.antigravity.remote.data.SessionPulseStatus
import app.antigravity.remote.data.WindowSummaryDto
import app.antigravity.remote.data.WorkspaceRootDto
import app.antigravity.remote.data.stripLegacyLaptopPrefix
import app.antigravity.remote.i18n.LanguagePreference
import app.antigravity.remote.i18n.wrapActivityForLocale
import app.antigravity.remote.network.ConnectionPhase
import app.antigravity.remote.network.ConnectionUiState
import app.antigravity.remote.security.SecuritySanitizer
import app.antigravity.remote.service.RemoteBridgeService
import app.antigravity.remote.ui.ArtifactPreviewModal
import app.antigravity.remote.ui.ChatScreen
import app.antigravity.remote.ui.ConfirmUndoDialog
import app.antigravity.remote.ui.LivingHiveScreen
import app.antigravity.remote.ui.PairingScreen
import app.antigravity.remote.ui.formatModelDisplayName
import app.antigravity.remote.ui.hasPostNotificationsPermission
import app.antigravity.remote.ui.isIgnoringBatteryOptimizations
import app.antigravity.remote.ui.openBatteryOptimizationExemption
import app.antigravity.remote.ui.theme.AntigravityRemoteTheme
import app.antigravity.remote.ui.theme.LocalEditorialPalette
import app.antigravity.remote.viewmodel.AppTab
import app.antigravity.remote.viewmodel.ArtifactPreviewSheetState
import app.antigravity.remote.viewmodel.MAX_STAGED_ATTACHMENTS
import app.antigravity.remote.viewmodel.MainUiState
import app.antigravity.remote.viewmodel.MainViewModel
import app.antigravity.remote.viewmodel.PROJECT_FILTER_ALL
import app.antigravity.remote.viewmodel.PROJECT_FILTER_GENERAL
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.io.File

class MainActivity : FragmentActivity() {

    private val viewModel: MainViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        handleNotificationOpenWindowIntent(intent)
        handleIncomingShareIntent(intent)

        setContent {
            val uiState by viewModel.uiState.collectAsStateWithLifecycle()
            var showUnpairConfirmDialog by rememberSaveable { mutableStateOf(false) }

            // Zero-flicker runtime RU/EN localization overlay preserving host FragmentActivity
            // ContextWrapper chain, Window token, ActivityResultRegistryOwner & OnBackPressedDispatcherOwner.
            val baseConfig = LocalConfiguration.current
            val localizedContext = remember(this@MainActivity, baseConfig, uiState.languagePreference) {
                this@MainActivity.wrapActivityForLocale(uiState.languagePreference, baseConfig)
            }
            val localizedConfig = remember(localizedContext) {
                localizedContext.resources.configuration
            }

            // RT-AUTH-03 / RT-V3-04: Enforce FLAG_SECURE whenever login, biometric lock,
            // permissions, SAS, connection sheet, or unpair confirmation are visible.
            val shouldSecureWindow = uiState.requiresFlagSecure || showUnpairConfirmDialog
            DisposableEffect(shouldSecureWindow) {
                if (shouldSecureWindow) {
                    window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                } else {
                    window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                }
                onDispose {}
            }

            CompositionLocalProvider(
                LocalContext provides localizedContext,
                LocalConfiguration provides localizedConfig,
                LocalActivityResultRegistryOwner provides this@MainActivity,
                LocalOnBackPressedDispatcherOwner provides this@MainActivity,
                LocalLifecycleOwner provides this@MainActivity
            ) {
                val isAppDarkTheme = when (uiState.themeMode.lowercase()) {
                    "dark" -> true
                    "light" -> false
                    else -> isSystemInDarkTheme()
                }

                AntigravityRemoteTheme(themeMode = uiState.themeMode) {
                    AntigravityRemoteApp(
                        activity = this@MainActivity,
                        uiState = uiState,
                        viewModel = viewModel,
                        isAppDarkTheme = isAppDarkTheme,
                        showUnpairConfirmDialog = showUnpairConfirmDialog,
                        onShowUnpairConfirmDialog = { showUnpairConfirmDialog = it }
                    )
                }
            }
        }
    }

    override fun onStart() {
        super.onStart()
        viewModel.onAppForegrounded()
    }

    override fun onStop() {
        viewModel.onAppBackgrounded()
        super.onStop()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleNotificationOpenWindowIntent(intent)
        handleIncomingShareIntent(intent)
    }

    private fun handleNotificationOpenWindowIntent(intent: Intent?) {
        if (intent == null) return
        val targetWindowId = intent.getStringExtra(RemoteBridgeService.EXTRA_OPEN_WINDOW_ID)?.trim().orEmpty()
        if (targetWindowId.isNotEmpty()) {
            intent.removeExtra(RemoteBridgeService.EXTRA_OPEN_WINDOW_ID)
            viewModel.openWindowFromNotification(targetWindowId)
        }
    }

    private fun handleIncomingShareIntent(intent: Intent?) {
        if (intent == null) return
        val action = intent.action ?: return
        if (action != Intent.ACTION_SEND && action != Intent.ACTION_SEND_MULTIPLE) return

        val mime = intent.type
        val rawUris: List<Uri> = when (action) {
            Intent.ACTION_SEND -> listOfNotNull(
                IntentCompat.getParcelableExtra(intent, Intent.EXTRA_STREAM, Uri::class.java)
            )

            Intent.ACTION_SEND_MULTIPLE -> IntentCompat.getParcelableArrayListExtra(
                intent,
                Intent.EXTRA_STREAM,
                Uri::class.java
            ).orEmpty().take(MAX_STAGED_ATTACHMENTS)

            else -> emptyList()
        }

        // RT-P2-01: Immediately consume/scrub the share intent so an untrusted intent cannot linger
        // across recompositions or post-unlock transitions.
        intent.action = null
        intent.removeExtra(Intent.EXTRA_STREAM)
        intent.clipData = null

        if (mime == null || !mime.startsWith("image/", ignoreCase = true)) return

        val safeUris = rawUris
            .filter { uri ->
                SecuritySanitizer.isSafeIncomingImageUri(
                    scheme = uri.scheme,
                    rawAuthority = uri.encodedAuthority ?: uri.authority,
                    ownPackageName = packageName
                )
            }
            .take(MAX_STAGED_ATTACHMENTS)
        if (safeUris.isNotEmpty()) {
            // CHAT-02: Buffer on cold start / biometric lock and drain automatically once ready & unlocked
            viewModel.queueSharedImagesFromIntent(safeUris)
        }
    }
}

/**
 * QA-V3-03: API-safe BiometricPrompt authenticators across Android 8–15 (API 26–35).
 * API 28–29 throw IllegalArgumentException if BIOMETRIC_STRONG is combined with DEVICE_CREDENTIAL.
 */
private fun allowedBiometricAuthenticators(): Int =
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
        BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL
    } else {
        BiometricManager.Authenticators.BIOMETRIC_WEAK or BiometricManager.Authenticators.DEVICE_CREDENTIAL
    }

private fun canAuthenticateWithBiometrics(context: Context): Boolean = runCatching {
    BiometricManager.from(context).canAuthenticate(allowedBiometricAuthenticators()) == BiometricManager.BIOMETRIC_SUCCESS
}.getOrDefault(false)

private fun launchBiometricPrompt(
    activity: FragmentActivity,
    localizedContext: Context,
    title: String,
    subtitle: String,
    onSuccess: () -> Unit,
    onError: (String) -> Unit
) {
    val authenticators = allowedBiometricAuthenticators()
    val canAuth = runCatching {
        BiometricManager.from(activity).canAuthenticate(authenticators) == BiometricManager.BIOMETRIC_SUCCESS
    }.getOrDefault(false)
    if (!canAuth) {
        onError(localizedContext.getString(R.string.biometric_error_unavailable))
        return
    }

    runCatching {
        val executor = ContextCompat.getMainExecutor(activity)
        val prompt = BiometricPrompt(
            activity,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    onSuccess()
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    if (errorCode != BiometricPrompt.ERROR_USER_CANCELED &&
                        errorCode != BiometricPrompt.ERROR_CANCELED &&
                        errorCode != BiometricPrompt.ERROR_NEGATIVE_BUTTON
                    ) {
                        onError(
                            errString.toString().ifBlank {
                                localizedContext.getString(R.string.biometric_error_canceled)
                            }
                        )
                    }
                }
            }
        )
        // QA-V3-03: NEVER call setNegativeButtonText when DEVICE_CREDENTIAL is in allowedAuthenticators
        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setAllowedAuthenticators(authenticators)
            .build()
        prompt.authenticate(promptInfo)
    }.onFailure { err ->
        onError(err.message ?: localizedContext.getString(R.string.biometric_error_launch))
    }
}

private sealed class ApkInstallResult {
    data object Launched : ApkInstallResult()
    data class NeedsUnknownSourcesPermission(val message: String) : ApkInstallResult()
    data class Failed(val message: String) : ApkInstallResult()
}

private fun installDownloadedApk(
    activity: Context,
    localizedContext: Context,
    apkFile: File
): ApkInstallResult {
    if (!apkFile.exists()) {
        return ApkInstallResult.Failed(localizedContext.getString(R.string.apk_error_missing))
    }
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && !activity.packageManager.canRequestPackageInstalls()) {
        val permIntent = Intent(
            Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
            Uri.parse("package:${activity.packageName}")
        ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        runCatching { activity.startActivity(permIntent) }
        return ApkInstallResult.NeedsUnknownSourcesPermission(
            localizedContext.getString(R.string.apk_error_unknown_sources)
        )
    }

    val uri = runCatching {
        FileProvider.getUriForFile(activity, "${activity.packageName}.fileprovider", apkFile)
    }.getOrElse {
        return ApkInstallResult.Failed(localizedContext.getString(R.string.apk_error_prepare))
    }

    val installIntent = Intent(Intent.ACTION_VIEW).apply {
        setDataAndType(uri, "application/vnd.android.package-archive")
        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
    }
    val started = runCatching { activity.startActivity(installIntent) }.isSuccess
    return if (started) {
        ApkInstallResult.Launched
    } else {
        ApkInstallResult.Failed(localizedContext.getString(R.string.apk_error_launch))
    }
}

@Composable
private fun rememberDrawerReliabilityStatus(
    context: Context,
    refreshTick: Int
): Pair<Boolean, Boolean> {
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

@Composable
private fun AntigravityRemoteApp(
    activity: FragmentActivity,
    uiState: MainUiState,
    viewModel: MainViewModel,
    isAppDarkTheme: Boolean,
    showUnpairConfirmDialog: Boolean,
    onShowUnpairConfirmDialog: (Boolean) -> Unit
) {
    val editorial = LocalEditorialPalette.current
    val localizedContext = LocalContext.current
    val latestLocalizedContext by rememberUpdatedState(localizedContext)
    val lifecycleOwner = LocalLifecycleOwner.current
    val snackbarHostState = remember { SnackbarHostState() }
    val drawerState = rememberDrawerState(initialValue = DrawerValue.Closed)
    val coroutineScope = rememberCoroutineScope()
    var permissionRefreshTick by remember { mutableStateOf(0) }
    var biometricLockError by remember { mutableStateOf<String?>(null) }
    var showWorkspacePicker by rememberSaveable { mutableStateOf(false) }
    var pendingApkInstallFile by remember { mutableStateOf<File?>(null) }
    val canUseBiometrics = remember(activity, permissionRefreshTick) { canAuthenticateWithBiometrics(activity) }

    // Feature 1: Multi-Photo Picker (up to 8 images) + multi-content fallback
    val photoPickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.PickMultipleVisualMedia(maxItems = MAX_STAGED_ATTACHMENTS)
    ) { uris ->
        if (uris.isNotEmpty()) viewModel.stageImageUris(uris)
    }

    val fallbackImagePickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.GetMultipleContents()
    ) { uris ->
        if (uris.isNotEmpty()) viewModel.stageImageUris(uris)
    }

    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { _ ->
        permissionRefreshTick++
    }

    val requestNotifications: () -> Unit = {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    val launchMultiPhotoPicker: () -> Unit = {
        viewModel.suppressNextBiometricRelock()
        val launched = if (ActivityResultContracts.PickVisualMedia.isPhotoPickerAvailable(activity)) {
            runCatching {
                photoPickerLauncher.launch(
                    PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly)
                )
            }.isSuccess
        } else {
            false
        }
        if (!launched) {
            runCatching { fallbackImagePickerLauncher.launch("image/*") }
        }
    }

    LaunchedEffect(Unit) {
        viewModel.snackbarMessages.collect { msg ->
            snackbarHostState.showSnackbar(msg)
        }
    }

    LaunchedEffect(Unit) {
        viewModel.apkReadyToInstall.collect { apkFile ->
            viewModel.suppressNextBiometricRelock()
            when (val res = installDownloadedApk(activity, latestLocalizedContext, apkFile)) {
                ApkInstallResult.Launched -> {
                    pendingApkInstallFile = null
                }

                is ApkInstallResult.NeedsUnknownSourcesPermission -> {
                    pendingApkInstallFile = apkFile
                    snackbarHostState.showSnackbar(res.message)
                }

                is ApkInstallResult.Failed -> {
                    pendingApkInstallFile = null
                    snackbarHostState.showSnackbar(res.message)
                }
            }
        }
    }

    // CHAT-03: Auto-resume APK installation when returning from Settings after granting Unknown Sources
    DisposableEffect(lifecycleOwner, pendingApkInstallFile) {
        val observer = LifecycleEventObserver { _, event ->
            val pending = pendingApkInstallFile
            if (event == Lifecycle.Event.ON_RESUME && pending != null) {
                pendingApkInstallFile = null
                val canInstall = Build.VERSION.SDK_INT < Build.VERSION_CODES.O ||
                    activity.packageManager.canRequestPackageInstalls()
                if (canInstall && pending.exists()) {
                    viewModel.suppressNextBiometricRelock()
                    val retryRes = installDownloadedApk(
                        activity = activity,
                        localizedContext = latestLocalizedContext,
                        apkFile = pending
                    )
                    if (retryRes is ApkInstallResult.Failed) {
                        coroutineScope.launch { snackbarHostState.showSnackbar(retryRes.message) }
                    }
                }
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    // Safety fallback: if biometrics were disabled in Android settings while app was locked, unlock gracefully
    LaunchedEffect(uiState.isPaired, uiState.isAppLocked, canUseBiometrics) {
        if (uiState.isPaired && uiState.isAppLocked && !canUseBiometrics) {
            viewModel.unlockAppFromBiometrics()
        }
    }

    val mainContent: @Composable () -> Unit = {
        Scaffold(
            snackbarHost = {
                SnackbarHost(
                    hostState = snackbarHostState,
                    modifier = Modifier
                        .navigationBarsPadding()
                        .imePadding()
                )
            },
            containerColor = editorial.bg,
            contentWindowInsets = WindowInsets(0, 0, 0, 0)
        ) { innerPadding ->
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
            ) {
                when {
                    !uiState.isInitialized -> {
                        Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                            CircularProgressIndicator(color = editorial.accent)
                        }
                    }

                    !uiState.isPaired -> {
                        PairingScreen(
                            isPairing = uiState.isPairing,
                            pairingStatus = uiState.pairingStatus,
                            pairingError = uiState.pairingError,
                            hasDiscoveryBundle = uiState.hasDiscoveryBundle,
                            forceQrMode = uiState.forceQrMode,
                            discoveryProbeState = uiState.discoveryProbeState,
                            loginRateLimitRemainingSec = uiState.loginRateLimitRemainingSec,
                            deviceLimitPrompt = uiState.deviceLimitPrompt,
                            canUseBiometrics = canUseBiometrics,
                            permissionRefreshTick = permissionRefreshTick,
                            onZeroQrLogin = { passwordChars, enableBio ->
                                viewModel.loginV3WithPassword(passwordChars, enableBio && canUseBiometrics)
                            },
                            onConfirmReplaceOldest = { viewModel.confirmReplaceOldestDeviceLogin() },
                            onDismissDeviceLimit = { viewModel.dismissDeviceLimitPrompt() },
                            onRefreshLaptopProbe = { viewModel.probeLaptopForLogin() },
                            onSetForceQrMode = { viewModel.setForceQrMode(it) },
                            onImportLocatorUri = { viewModel.importLocatorUri(it) },
                            onScanResult = { viewModel.pairWithRawPayload(it) },
                            onCancelPairing = { viewModel.cancelPairing() },
                            onClearPairingError = { viewModel.clearPairingError() },
                            onRequestNotificationPermission = requestNotifications,
                            onSensitiveUiChanged = { viewModel.setPairingSensitiveUiActive(it) },
                            modifier = Modifier
                                .statusBarsPadding()
                                .navigationBarsPadding()
                        )
                    }

                    uiState.isAppLocked -> {
                        val defaultLaptopName = stringResource(R.string.default_laptop_name)
                        val promptTitle = stringResource(R.string.app_name)
                        val promptSubtitle = stringResource(R.string.biometric_prompt_subtitle)
                        BiometricLockScreen(
                            serverName = uiState.config?.serverName ?: defaultLaptopName,
                            errorMessage = biometricLockError,
                            onUnlockClick = {
                                biometricLockError = null
                                launchBiometricPrompt(
                                    activity = activity,
                                    localizedContext = localizedContext,
                                    title = promptTitle,
                                    subtitle = promptSubtitle,
                                    onSuccess = {
                                        biometricLockError = null
                                        viewModel.unlockAppFromBiometrics()
                                    },
                                    onError = { msg -> biometricLockError = msg }
                                )
                            },
                            modifier = Modifier
                                .statusBarsPadding()
                                .navigationBarsPadding()
                        )
                    }

                    else -> {
                        val activeWinId = uiState.activeWindow?.windowId
                        val activeLastActivityMs = activeWinId?.let { id ->
                            uiState.lastActivityAtMs[id] ?: uiState.activeWindow?.effectiveLastActivityAt
                        } ?: 0L
                        val hasDrawerAlertDot = uiState.otherWindowsPermissionCount > 0 ||
                            uiState.windows.any { w ->
                                w.windowId != activeWinId &&
                                    uiState.sessionPulseFor(w.windowId).status == SessionPulseStatus.STALLED
                            }
                        val effectiveTab = if (uiState.activeWindowHasSwarm) uiState.activeTab else AppTab.CHAT

                        Column(modifier = Modifier.fillMaxSize()) {
                            CleanEditorialTopChrome(
                                activeWindow = uiState.activeWindow,
                                serverName = uiState.config?.serverName ?: stringResource(R.string.app_name),
                                connection = uiState.connection,
                                activeTab = effectiveTab,
                                showSwarmTab = uiState.activeWindowHasSwarm,
                                pendingPermissionCount = uiState.pendingPermissions.size,
                                hasDrawerAlertDot = hasDrawerAlertDot,
                                workingBeesCount = uiState.swarm.activeWorkingCount,
                                totalBeesCount = uiState.swarm.visibleAgentCount,
                                swarmApproved = uiState.swarm.isApproved,
                                onOpenDrawer = {
                                    viewModel.refreshWorkspaces()
                                    coroutineScope.launch { drawerState.open() }
                                },
                                onSelectTab = { viewModel.selectTab(it) },
                                onReconnectNow = { viewModel.reconnectNow() }
                            )

                            // Offline cached history notice
                            if (uiState.isOfflineCachedView) {
                                Surface(
                                    color = editorial.surface2,
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Text(
                                        text = stringResource(R.string.banner_offline_cached),
                                        style = MaterialTheme.typography.labelSmall,
                                        color = editorial.textMuted,
                                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 5.dp)
                                    )
                                }
                            }

                            // Other-window pending permission alert pill
                            if (uiState.otherWindowsPermissionCount > 0) {
                                val targetPermWindowId = uiState.pendingPermissions
                                    .firstOrNull { it.windowId != activeWinId }
                                    ?.windowId
                                Surface(
                                    onClick = {
                                        if (targetPermWindowId != null) {
                                            viewModel.selectWindow(targetPermWindowId)
                                            viewModel.selectTab(AppTab.CHAT)
                                        } else {
                                            coroutineScope.launch { drawerState.open() }
                                        }
                                    },
                                    color = editorial.honeySoft,
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(horizontal = 14.dp, vertical = 7.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.SpaceBetween
                                    ) {
                                        Text(
                                            text = stringResource(
                                                R.string.banner_other_window_perms,
                                                uiState.otherWindowsPermissionCount
                                            ),
                                            style = MaterialTheme.typography.labelSmall,
                                            color = editorial.honey
                                        )
                                        Text(
                                            text = stringResource(R.string.banner_other_window_open),
                                            style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.SemiBold),
                                            color = editorial.honey
                                        )
                                    }
                                }
                            }

                            when (effectiveTab) {
                                AppTab.CHAT -> ChatScreen(
                                    window = uiState.activeWindow,
                                    displayItems = uiState.activeDisplayItems,
                                    pendingPermissions = uiState.activeWindowPermissions,
                                    inFlightPermissionIds = uiState.inFlightPermissionIds,
                                    capabilities = uiState.capabilities,
                                    availableSlashCommands = uiState.availableSlashCommands,
                                    stagedAttachments = uiState.activeStagedAttachments,
                                    heldQueuedPrompts = uiState.activeHeldQueuedPrompts,
                                    draftText = uiState.activeDraft,
                                    onDraftTextChange = { text ->
                                        uiState.activeWindow?.windowId?.let { id ->
                                            viewModel.updateDraftForWindow(id, text)
                                        }
                                    },
                                    isCompressingImage = uiState.isCompressingImage,
                                    isSendingPrompt = uiState.isSendingPrompt,
                                    isCreatingWindow = uiState.isCreatingWindow,
                                    isOffline = uiState.connection.phase != ConnectionPhase.ONLINE,
                                    isReverting = uiState.activeWindow?.windowId?.let { it in uiState.revertingWindowIds } == true,
                                    lastActivityAtMs = activeLastActivityMs,
                                    onSendPrompt = { text, restoreDraft -> viewModel.sendPrompt(text, restoreDraft) },
                                    onSendHeldPromptNow = { viewModel.sendHeldPromptNow(it) },
                                    onEditHeldPrompt = { viewModel.editHeldPrompt(it) },
                                    onRemoveHeldPrompt = { viewModel.removeHeldPrompt(it) },
                                    onCancelTurn = { viewModel.cancelActiveTurn() },
                                    onPickImage = launchMultiPhotoPicker,
                                    onRemoveStagedAttachment = { viewModel.removeStagedAttachment(it) },
                                    onClearStagedAttachments = { viewModel.clearStagedAttachment() },
                                    onLoadChatPhotoBytes = { viewModel.loadChatPhotoBytes(it) },
                                    onLoadArtifactImageBytes = { viewModel.loadArtifactImageBytes(it) },
                                    onOpenArtifactPreview = { id, title -> viewModel.openArtifactPreview(id, title) },
                                    onRequestRevert = { msg ->
                                        uiState.activeWindow?.windowId?.let { winId ->
                                            viewModel.openRevertConfirm(winId, msg)
                                        }
                                    },
                                    onShowSnackbar = { msg -> viewModel.showSnackbarMessage(msg) },
                                    onSelectModel = { viewModel.selectModel(it) },
                                    onSelectThoughtLevel = { viewModel.selectThoughtLevel(it) },
                                    onSelectPolicy = { viewModel.requestPolicyChange(it) },
                                    onRespondPermission = { id, opt -> viewModel.respondToPermission(id, opt) },
                                    onCreateWindow = {
                                        if (uiState.effectiveProjects.isNotEmpty() || uiState.workspaceRoots.size > 1) {
                                            showWorkspacePicker = true
                                        } else {
                                            viewModel.createNewWindow()
                                        }
                                    },
                                    modifier = Modifier.weight(1f)
                                )

                                // LivingHiveScreen.kt preserved 1-to-1 with ZERO edits!
                                AppTab.SWARM -> LivingHiveScreen(
                                    uiState = uiState.swarm,
                                    pollenEvents = viewModel.pollenEvents,
                                    demoStepIndex = uiState.demoStepIndex,
                                    onSelectBee = { viewModel.selectBee(it) },
                                    onToggleViewMode = { viewModel.toggleHiveViewMode() },
                                    onToggleFilterSelectedBee = { viewModel.toggleFilterBySelectedBee() },
                                    onClearFilter = { viewModel.clearBoardFilter() },
                                    onFocusBeeFromBoard = { viewModel.focusBeeFromBoard(it) },
                                    onStartDemo = { viewModel.startDemoHive() },
                                    onAdvanceDemoStep = { viewModel.advanceDemoStep() },
                                    onExitDemo = { viewModel.exitDemoHive() },
                                    modifier = Modifier
                                        .weight(1f)
                                        .navigationBarsPadding()
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    // Wrap paired unlocked UI in Slide-Out Left ModalNavigationDrawer (Screen 4 of Approved Mockup)
    if (uiState.isInitialized && uiState.isPaired && !uiState.isAppLocked) {
        BackHandler(enabled = drawerState.isOpen) {
            coroutineScope.launch { drawerState.close() }
        }

        ModalNavigationDrawer(
            drawerState = drawerState,
            gesturesEnabled = uiState.artifactPreview is ArtifactPreviewSheetState.Closed && uiState.revertConfirmModal == null,
            scrimColor = editorial.scrim,
            drawerContent = {
                ModalDrawerSheet(
                    drawerContainerColor = editorial.surface,
                    drawerContentColor = editorial.text,
                    windowInsets = WindowInsets(0, 0, 0, 0),
                    modifier = Modifier
                        .fillMaxWidth(0.84f)
                        .widthIn(max = 328.dp)
                        .fillMaxHeight()
                ) {
                    EditorialSlideOutDrawerContent(
                        activity = activity,
                        uiState = uiState,
                        isDrawerOpen = drawerState.isOpen,
                        canUseBiometrics = canUseBiometrics,
                        permissionRefreshTick = permissionRefreshTick,
                        onCloseDrawer = { coroutineScope.launch { drawerState.close() } },
                        onNewSessionClick = {
                            if (uiState.effectiveProjects.isNotEmpty() || uiState.workspaceRoots.size > 1) {
                                showWorkspacePicker = true
                            } else {
                                coroutineScope.launch { drawerState.close() }
                                viewModel.createNewWindow()
                            }
                        },
                        onSelectProjectFilter = { viewModel.selectProjectFilter(it) },
                        onSelectWindow = { id ->
                            viewModel.selectWindow(id)
                            viewModel.selectTab(AppTab.CHAT)
                            coroutineScope.launch { drawerState.close() }
                        },
                        onSelectTheme = { viewModel.setThemeMode(it) },
                        onSelectLanguage = { viewModel.setLanguagePreference(it) },
                        onToggleHoldQueuedMessages = { viewModel.setHoldQueuedMessagesEnabled(it) },
                        onToggleAgentReplyNotifications = { viewModel.setAgentReplyNotificationsEnabled(it) },
                        onToggleNotificationTextPreview = { viewModel.setNotificationTextPreviewEnabled(it) },
                        onToggleBiometricLock = { enabled ->
                            if (enabled && canUseBiometrics) {
                                launchBiometricPrompt(
                                    activity = activity,
                                    localizedContext = localizedContext,
                                    title = localizedContext.getString(R.string.biometric_prompt_enable_title),
                                    subtitle = localizedContext.getString(R.string.biometric_prompt_subtitle),
                                    onSuccess = { viewModel.setBiometricLockEnabled(true) },
                                    onError = {}
                                )
                            } else {
                                viewModel.setBiometricLockEnabled(false)
                            }
                        },
                        onCheckForUpdate = { viewModel.checkAndDownloadAppUpdate() },
                        onRequestNotificationPermission = requestNotifications,
                        onRequestUnpair = { onShowUnpairConfirmDialog(true) }
                    )
                }
            },
            content = mainContent
        )
    } else {
        mainContent()
    }

    // Project & Workspace Picker Dialog (when Antigravity projects or multiple workspace roots exist)
    if (showWorkspacePicker && !uiState.isAppLocked) {
        WorkspacePickerDialog(
            projects = uiState.effectiveProjects,
            selectedProjectFilter = uiState.selectedProjectFilter,
            roots = uiState.workspaceRoots,
            onSelectProject = { projKey ->
                showWorkspacePicker = false
                coroutineScope.launch { drawerState.close() }
                viewModel.createNewWindow(projectKey = projKey)
            },
            onSelectCwd = { cwd ->
                showWorkspacePicker = false
                coroutineScope.launch { drawerState.close() }
                viewModel.createNewWindow(cwd = cwd)
            },
            onDismiss = { showWorkspacePicker = false }
        )
    }

    // Confirmed Unpair Dialog (FLAG_SECURE enforced while open; never unpairs on a single accidental tap)
    if (showUnpairConfirmDialog) {
        AlertDialog(
            onDismissRequest = { onShowUnpairConfirmDialog(false) },
            containerColor = editorial.surface,
            titleContentColor = editorial.text,
            textContentColor = editorial.textMuted,
            title = {
                Text(
                    text = stringResource(R.string.dialog_unpair_title),
                    style = MaterialTheme.typography.titleMedium
                )
            },
            text = {
                Text(
                    text = stringResource(R.string.dialog_unpair_body),
                    style = MaterialTheme.typography.bodySmall
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        onShowUnpairConfirmDialog(false)
                        coroutineScope.launch { drawerState.close() }
                        viewModel.unpair()
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = editorial.danger,
                        contentColor = Color.White
                    ),
                    shape = RoundedCornerShape(12.dp)
                ) {
                    Text(stringResource(R.string.dialog_unpair_confirm), fontWeight = FontWeight.SemiBold)
                }
            },
            dismissButton = {
                TextButton(onClick = { onShowUnpairConfirmDialog(false) }) {
                    Text(stringResource(R.string.action_cancel), color = editorial.textMuted)
                }
            }
        )
    }

    // Root-Level Full-Screen Sandboxed Artifact & Mockup Preview Modal (Feature 6)
    if (uiState.artifactPreview !is ArtifactPreviewSheetState.Closed && !uiState.isAppLocked) {
        ArtifactPreviewModal(
            state = uiState.artifactPreview,
            appIsDarkTheme = isAppDarkTheme,
            onRetry = { id, title -> viewModel.openArtifactPreview(id, title) },
            onOpenNestedArtifact = { id, title -> viewModel.openArtifactPreview(id, title) },
            onLoadArtifactImageBytes = { viewModel.loadArtifactImageBytes(it) },
            onDismiss = { viewModel.closeArtifactPreview() }
        )
    }

    // Root-Level 1:1 Desktop Confirm Undo Modal (WS3 Prompt Revert)
    val activeRevertModal = uiState.revertConfirmModal
    if (activeRevertModal != null && !uiState.isAppLocked) {
        ConfirmUndoDialog(
            state = activeRevertModal,
            conversationOnly = uiState.revertModalConversationOnly,
            onSetConversationOnly = { viewModel.setRevertModalConversationOnly(it) },
            onConfirm = { viewModel.confirmRevert() },
            onDismiss = { viewModel.dismissRevertConfirm() }
        )
    }
}

@Composable
private fun CleanEditorialTopChrome(
    activeWindow: WindowSummaryDto?,
    serverName: String,
    connection: ConnectionUiState,
    activeTab: AppTab,
    showSwarmTab: Boolean,
    pendingPermissionCount: Int,
    hasDrawerAlertDot: Boolean,
    workingBeesCount: Int,
    totalBeesCount: Int,
    swarmApproved: Boolean,
    onOpenDrawer: () -> Unit,
    onSelectTab: (AppTab) -> Unit,
    onReconnectNow: () -> Unit
) {
    val editorial = LocalEditorialPalette.current
    val isOnline = connection.phase == ConnectionPhase.ONLINE

    val statusDotColor = when (connection.phase) {
        ConnectionPhase.ONLINE -> editorial.green
        ConnectionPhase.CONNECTING, ConnectionPhase.RECONNECTING -> editorial.honey
        ConnectionPhase.DISCONNECTED -> editorial.danger
    }
    val statusLabel = when (connection.phase) {
        ConnectionPhase.ONLINE -> stringResource(R.string.status_connected)
        ConnectionPhase.CONNECTING -> stringResource(R.string.status_connecting)
        ConnectionPhase.RECONNECTING -> stringResource(R.string.status_reconnecting)
        ConnectionPhase.DISCONNECTED -> stringResource(R.string.status_disconnected)
    }

    Surface(
        color = editorial.bg,
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .statusBarsPadding()
        ) {
            // Minimal Clean Top Bar: [☰] on left | Centered Active Title + Connection Pill | Symmetrical 36.dp Spacer
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp, vertical = 9.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Box(modifier = Modifier.size(36.dp)) {
                    Surface(
                        onClick = onOpenDrawer,
                        shape = CircleShape,
                        color = editorial.surface2,
                        border = BorderStroke(1.dp, editorial.border),
                        modifier = Modifier.fillMaxSize()
                    ) {
                        Box(contentAlignment = Alignment.Center) {
                            Icon(
                                imageVector = Icons.Rounded.Menu,
                                contentDescription = stringResource(R.string.cd_open_drawer),
                                tint = editorial.text,
                                modifier = Modifier.size(19.dp)
                            )
                        }
                    }
                    if (hasDrawerAlertDot) {
                        Box(
                            modifier = Modifier
                                .align(Alignment.TopEnd)
                                .padding(2.dp)
                                .size(8.dp)
                                .clip(CircleShape)
                                .background(editorial.honey)
                        )
                    }
                }

                // Centered Active Session Title + Clickable Connection Status Pill
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .clip(RoundedCornerShape(12.dp)),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(2.dp)
                ) {
                    Text(
                        text = activeWindow?.title?.ifBlank { stringResource(R.string.default_chat_title) }
                            ?: serverName,
                        style = MaterialTheme.typography.titleSmall.copy(
                            fontSize = 15.sp,
                            fontWeight = FontWeight.SemiBold
                        ),
                        color = editorial.text,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Surface(
                        onClick = if (isOnline) onOpenDrawer else onReconnectNow,
                        shape = RoundedCornerShape(999.dp),
                        color = Color.Transparent
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 1.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(5.dp)
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(7.dp)
                                    .clip(CircleShape)
                                    .background(statusDotColor)
                            )
                            Text(
                                text = statusLabel,
                                style = MaterialTheme.typography.labelSmall.copy(fontSize = 11.5.sp),
                                color = editorial.textMuted,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                }

                // Symmetrical right spacer (NO '+' or '⚙' clutter in top bar!)
                Spacer(modifier = Modifier.size(36.dp))
            }

            // Per-Session Swarm Switcher (shown STRICTLY when active session owns a Swarm!)
            // Zero-layout-shift segmented bar: equal weight(1f) + fixed 38.dp height + single-line ellipsis
            if (showSwarmTab) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(start = 16.dp, end = 16.dp, bottom = 9.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = editorial.surface,
                        border = BorderStroke(1.dp, editorial.border),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(3.dp),
                            horizontalArrangement = Arrangement.spacedBy(3.dp)
                        ) {
                            val chatActive = activeTab == AppTab.CHAT
                            Surface(
                                onClick = { onSelectTab(AppTab.CHAT) },
                                shape = RoundedCornerShape(9.dp),
                                color = if (chatActive) editorial.surface3 else Color.Transparent,
                                modifier = Modifier
                                    .weight(1f)
                                    .height(38.dp)
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxSize()
                                        .padding(horizontal = 8.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.Center
                                ) {
                                    Text(
                                        text = stringResource(R.string.tab_chat),
                                        style = MaterialTheme.typography.labelMedium,
                                        color = if (chatActive) editorial.text else editorial.textMuted,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                    if (pendingPermissionCount > 0) {
                                        Spacer(modifier = Modifier.width(6.dp))
                                        Surface(
                                            shape = RoundedCornerShape(999.dp),
                                            color = editorial.honey
                                        ) {
                                            Text(
                                                text = "$pendingPermissionCount",
                                                style = MaterialTheme.typography.labelSmall.copy(fontSize = 10.5.sp),
                                                color = Color(0xFF1F1600),
                                                modifier = Modifier.padding(horizontal = 6.dp, vertical = 1.dp)
                                            )
                                        }
                                    }
                                }
                            }

                            val swarmActive = activeTab == AppTab.SWARM
                            val swarmBase = stringResource(R.string.tab_swarm)
                            Surface(
                                onClick = { onSelectTab(AppTab.SWARM) },
                                shape = RoundedCornerShape(9.dp),
                                color = if (swarmActive) editorial.surface3 else Color.Transparent,
                                modifier = Modifier
                                    .weight(1f)
                                    .height(38.dp)
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxSize()
                                        .padding(horizontal = 8.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.Center
                                ) {
                                    if (workingBeesCount > 0) {
                                        Box(
                                            modifier = Modifier
                                                .size(6.dp)
                                                .clip(CircleShape)
                                                .background(editorial.green)
                                        )
                                        Spacer(modifier = Modifier.width(5.dp))
                                    }
                                    val swarmLabel = when {
                                        totalBeesCount > 0 && workingBeesCount > 0 -> "$swarmBase · $workingBeesCount/$totalBeesCount"
                                        swarmApproved -> "$swarmBase · ✓"
                                        totalBeesCount > 0 -> "$swarmBase · $totalBeesCount"
                                        else -> swarmBase
                                    }
                                    Text(
                                        text = swarmLabel,
                                        style = MaterialTheme.typography.labelMedium,
                                        color = if (swarmActive) editorial.text else editorial.textMuted,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                            }
                        }
                    }
                }
            }

            // Amber Reconnect Strip when disconnected/reconnecting
            if (!isOnline) {
                Surface(
                    color = editorial.honeySoft,
                    border = BorderStroke(1.dp, editorial.honeyBorder),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(start = 12.dp, end = 12.dp, bottom = 8.dp)
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(start = 12.dp, end = 8.dp, top = 7.dp, bottom = 7.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            text = connection.lastError?.take(72)
                                ?: stringResource(R.string.status_reconnecting_banner),
                            style = MaterialTheme.typography.labelSmall,
                            color = editorial.honey,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f)
                        )
                        Surface(
                            onClick = onReconnectNow,
                            shape = RoundedCornerShape(9.dp),
                            color = editorial.accent
                        ) {
                            Text(
                                text = stringResource(R.string.status_reconnect_now_short),
                                style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.SemiBold),
                                color = editorial.accentFg,
                                modifier = Modifier.padding(horizontal = 11.dp, vertical = 6.dp)
                            )
                        }
                    }
                }
            }

            HorizontalDivider(color = editorial.border)
        }
    }
}

// =========================================================================
// Clean 2-Tab Slide-Out Left Drawer (Chats | Settings — Strictly 2 Tabs)
// =========================================================================

private enum class DrawerTab { CHATS, SETTINGS }

@Composable
private fun EditorialSlideOutDrawerContent(
    activity: FragmentActivity,
    uiState: MainUiState,
    isDrawerOpen: Boolean,
    canUseBiometrics: Boolean,
    permissionRefreshTick: Int,
    onCloseDrawer: () -> Unit,
    onNewSessionClick: () -> Unit,
    onSelectProjectFilter: (String) -> Unit,
    onSelectWindow: (String) -> Unit,
    onSelectTheme: (String) -> Unit,
    onSelectLanguage: (LanguagePreference) -> Unit,
    onToggleHoldQueuedMessages: (Boolean) -> Unit,
    onToggleAgentReplyNotifications: (Boolean) -> Unit,
    onToggleNotificationTextPreview: (Boolean) -> Unit,
    onToggleBiometricLock: (Boolean) -> Unit,
    onCheckForUpdate: () -> Unit,
    onRequestNotificationPermission: () -> Unit,
    onRequestUnpair: () -> Unit
) {
    val editorial = LocalEditorialPalette.current
    val (batteryExempt, hasNotifPermission) = rememberDrawerReliabilityStatus(activity, permissionRefreshTick)
    var selectedDrawerTab by rememberSaveable { mutableStateOf(DrawerTab.CHATS) }

    // 1-second pulse ticker runs STRICTLY while drawer is open and any session is running
    var drawerNowMs by remember { mutableLongStateOf(System.currentTimeMillis()) }
    val hasRunningWindow = uiState.windows.any { it.runState == "running" }
    LaunchedEffect(isDrawerOpen, hasRunningWindow) {
        if (!isDrawerOpen) return@LaunchedEffect
        drawerNowMs = System.currentTimeMillis()
        if (!hasRunningWindow) return@LaunchedEffect
        while (true) {
            delay(1_000L)
            drawerNowMs = System.currentTimeMillis()
        }
    }

    val isRussian = uiState.languagePreference.isRussian
    val config = uiState.config
    val isOnline = uiState.connection.phase == ConnectionPhase.ONLINE
    val statusDotColor = when (uiState.connection.phase) {
        ConnectionPhase.ONLINE -> editorial.green
        ConnectionPhase.CONNECTING, ConnectionPhase.RECONNECTING -> editorial.honey
        ConnectionPhase.DISCONNECTED -> editorial.danger
    }
    val connShort = when (uiState.connection.phase) {
        ConnectionPhase.ONLINE -> stringResource(R.string.status_connected)
        ConnectionPhase.CONNECTING -> stringResource(R.string.status_connecting)
        ConnectionPhase.RECONNECTING -> stringResource(R.string.status_reconnecting)
        ConnectionPhase.DISCONNECTED -> stringResource(R.string.status_disconnected)
    }
    val serverDisplayName = config?.serverName?.ifBlank { null }
        ?: stringResource(R.string.default_laptop_name)
    val needsNotifPerm = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && !hasNotifPermission
    val bgReady = batteryExempt && !needsNotifPerm

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(editorial.surface)
            .statusBarsPadding()
            .navigationBarsPadding()
    ) {
        // Sticky Header + Zero-Layout-Shift 2-Tab Segmented Switcher (Чаты | Настройки)
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = editorial.accent,
                    modifier = Modifier.size(30.dp)
                ) {
                    Box(contentAlignment = Alignment.Center) {
                        Text("✦", fontSize = 15.sp, color = editorial.accentFg)
                    }
                }
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = stringResource(R.string.app_name),
                        style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
                        color = editorial.text,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(5.dp)
                    ) {
                        Box(
                            modifier = Modifier
                                .size(6.dp)
                                .clip(CircleShape)
                                .background(statusDotColor)
                        )
                        Text(
                            text = "$serverDisplayName · $connShort",
                            style = MaterialTheme.typography.labelSmall,
                            color = editorial.textMuted,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
                IconButton(
                    onClick = onCloseDrawer,
                    modifier = Modifier.size(32.dp)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Close,
                        contentDescription = stringResource(R.string.cd_close_drawer),
                        tint = editorial.textMuted,
                        modifier = Modifier.size(18.dp)
                    )
                }
            }

            // Strictly 2-Tab Segmented Switcher (Zero Layout Shift: weight(1f), 38.dp, single-line)
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = editorial.bg,
                border = BorderStroke(1.dp, editorial.border),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(3.dp),
                    horizontalArrangement = Arrangement.spacedBy(3.dp)
                ) {
                    val chatsSelected = selectedDrawerTab == DrawerTab.CHATS
                    Surface(
                        onClick = { selectedDrawerTab = DrawerTab.CHATS },
                        shape = RoundedCornerShape(9.dp),
                        color = if (chatsSelected) editorial.surface3 else Color.Transparent,
                        modifier = Modifier
                            .weight(1f)
                            .height(38.dp)
                    ) {
                        Box(
                            modifier = Modifier
                                .fillMaxSize()
                                .padding(horizontal = 8.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = stringResource(R.string.drawer_tab_chats),
                                style = MaterialTheme.typography.labelMedium.copy(
                                    fontWeight = if (chatsSelected) FontWeight.SemiBold else FontWeight.Medium
                                ),
                                color = if (chatsSelected) editorial.text else editorial.textMuted,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }

                    val settingsSelected = selectedDrawerTab == DrawerTab.SETTINGS
                    Surface(
                        onClick = { selectedDrawerTab = DrawerTab.SETTINGS },
                        shape = RoundedCornerShape(9.dp),
                        color = if (settingsSelected) editorial.surface3 else Color.Transparent,
                        modifier = Modifier
                            .weight(1f)
                            .height(38.dp)
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxSize()
                                .padding(horizontal = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.Center
                        ) {
                            Text(
                                text = stringResource(R.string.drawer_tab_settings),
                                style = MaterialTheme.typography.labelMedium.copy(
                                    fontWeight = if (settingsSelected) FontWeight.SemiBold else FontWeight.Medium
                                ),
                                color = if (settingsSelected) editorial.text else editorial.textMuted,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            if (!bgReady) {
                                Spacer(modifier = Modifier.width(5.dp))
                                Box(
                                    modifier = Modifier
                                        .size(6.dp)
                                        .clip(CircleShape)
                                        .background(editorial.honey)
                                )
                            }
                        }
                    }
                }
            }
        }

        HorizontalDivider(color = editorial.border)

        when (selectedDrawerTab) {
            DrawerTab.CHATS -> {
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 12.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    // Primary Terracotta CTA: + Новая сессия / + New session
                    Button(
                        onClick = onNewSessionClick,
                        enabled = !uiState.isCreatingWindow && isOnline,
                        shape = RoundedCornerShape(16.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = editorial.accent,
                            contentColor = editorial.accentFg,
                            disabledContainerColor = editorial.surface2,
                            disabledContentColor = editorial.textFaint
                        ),
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(44.dp)
                    ) {
                        if (uiState.isCreatingWindow) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(16.dp),
                                strokeWidth = 2.dp,
                                color = editorial.accentFg
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(stringResource(R.string.drawer_creating_session), fontWeight = FontWeight.SemiBold)
                        } else {
                            Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(stringResource(R.string.drawer_new_session), fontWeight = FontWeight.SemiBold)
                        }
                    }

                    val liveProjects = uiState.effectiveProjects
                    if (liveProjects.isNotEmpty()) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            DrawerProjectFilterPill(
                                label = "${stringResource(R.string.drawer_filter_all)} · ${uiState.windows.size}",
                                selected = uiState.selectedProjectFilter == PROJECT_FILTER_ALL,
                                onClick = { onSelectProjectFilter(PROJECT_FILTER_ALL) }
                            )
                            liveProjects.forEach { proj ->
                                DrawerProjectFilterPill(
                                    label = "📁 ${proj.name} · ${proj.chatCount}",
                                    selected = uiState.selectedProjectFilter == proj.projectKey,
                                    onClick = { onSelectProjectFilter(proj.projectKey) }
                                )
                            }
                            DrawerProjectFilterPill(
                                label = "${stringResource(R.string.drawer_filter_general)} · ${uiState.generalChatCount}",
                                selected = uiState.selectedProjectFilter == PROJECT_FILTER_GENERAL,
                                onClick = { onSelectProjectFilter(PROJECT_FILTER_GENERAL) }
                            )
                        }
                    }

                    // Full-height virtualized session list (handles hundreds of Antigravity chats smoothly)
                    val displayedWindows = uiState.filteredDrawerWindows
                    val drawerListState = rememberLazyListState()
                    val topWindowId = displayedWindows.firstOrNull()?.windowId
                    var prevTopWindowId by remember(uiState.selectedProjectFilter) { mutableStateOf<String?>(null) }

                    LaunchedEffect(isDrawerOpen, uiState.selectedProjectFilter) {
                        if (isDrawerOpen && displayedWindows.isNotEmpty()) {
                            drawerListState.scrollToItem(0)
                        }
                        prevTopWindowId = displayedWindows.firstOrNull()?.windowId
                    }

                    LaunchedEffect(topWindowId) {
                        val priorTop = prevTopWindowId
                        if (
                            isDrawerOpen &&
                            topWindowId != null &&
                            priorTop != null &&
                            topWindowId != priorTop &&
                            !drawerListState.isScrollInProgress &&
                            drawerListState.firstVisibleItemScrollOffset <= 12
                        ) {
                            val anchoredId = displayedWindows.getOrNull(drawerListState.firstVisibleItemIndex)?.windowId
                            if (drawerListState.firstVisibleItemIndex == 0 || anchoredId == priorTop) {
                                drawerListState.scrollToItem(0)
                            }
                        }
                        prevTopWindowId = topWindowId
                    }

                    if (displayedWindows.isEmpty()) {
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .fillMaxWidth()
                        ) {
                            Text(
                                text = stringResource(R.string.drawer_empty_sessions),
                                style = MaterialTheme.typography.bodySmall,
                                color = editorial.textMuted,
                                modifier = Modifier.padding(top = 6.dp)
                            )
                        }
                    } else {
                        val workingWord = stringResource(R.string.session_working)
                        val defaultChatTitle = stringResource(R.string.default_chat_title)
                        LazyColumn(
                            state = drawerListState,
                            modifier = Modifier
                                .weight(1f)
                                .fillMaxWidth(),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            items(
                                items = displayedWindows,
                                key = { it.windowId }
                            ) { win ->
                                val selected = win.windowId == uiState.activeWindow?.windowId
                                val pulse = uiState.sessionPulseFor(win.windowId, drawerNowMs)
                                val winPermCount = uiState.pendingPermissions.count { it.windowId == win.windowId }
                                val isStalled = pulse.status == SessionPulseStatus.STALLED
                                val boundSwarm = uiState.swarmsByWindow[win.windowId]
                                val winHasSwarm = win.hasSwarm || boundSwarm != null
                                val swarmWorking = boundSwarm?.activeWorkingCount ?: win.swarmWorkingCount
                                val swarmTotal = boundSwarm?.visibleAgentCount ?: win.swarmTotalCount
                                val swarmBadgeLabel = when {
                                    swarmWorking > 0 && swarmTotal > 0 -> "🐝 $swarmWorking/$swarmTotal"
                                    swarmTotal > 0 -> "🐝 $swarmTotal"
                                    else -> "🐝"
                                }

                                val row2Text: String
                                val row2Color: Color
                                when (pulse.status) {
                                    SessionPulseStatus.STALLED -> {
                                        row2Text = "⚠ ${pulse.drawerRowSubtitle}"
                                        row2Color = editorial.honey
                                    }
                                    SessionPulseStatus.ACTIVE -> {
                                        val modelPolicy = formatWindowDrawerSubtitle(
                                            win = win,
                                            nowMs = drawerNowMs,
                                            isRussian = isRussian,
                                            includeTime = false
                                        )
                                        row2Text = "● $workingWord · $modelPolicy"
                                        row2Color = editorial.green
                                    }
                                    SessionPulseStatus.IDLE -> {
                                        row2Text = formatWindowDrawerSubtitle(
                                            win = win,
                                            nowMs = drawerNowMs,
                                            isRussian = isRussian,
                                            includeTime = true
                                        )
                                        row2Color = editorial.textMuted
                                    }
                                }

                                Surface(
                                    onClick = { onSelectWindow(win.windowId) },
                                    shape = RoundedCornerShape(16.dp),
                                    color = when {
                                        selected -> editorial.accentSoft
                                        isStalled -> editorial.honeySoft
                                        else -> editorial.bg
                                    },
                                    border = BorderStroke(
                                        1.dp,
                                        when {
                                            selected -> editorial.accent
                                            isStalled -> editorial.honeyBorder
                                            else -> editorial.border
                                        }
                                    ),
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(start = 12.dp, end = 6.dp, top = 10.dp, bottom = 10.dp),
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Column(
                                            modifier = Modifier.weight(1f),
                                            verticalArrangement = Arrangement.spacedBy(3.dp)
                                        ) {
                                            Row(
                                                modifier = Modifier.fillMaxWidth(),
                                                verticalAlignment = Alignment.CenterVertically,
                                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                                            ) {
                                                Text(
                                                    text = win.title.ifBlank { defaultChatTitle },
                                                    style = MaterialTheme.typography.titleSmall.copy(fontSize = 13.5.sp),
                                                    color = editorial.text,
                                                    maxLines = 1,
                                                    overflow = TextOverflow.Ellipsis,
                                                    modifier = Modifier.weight(1f)
                                                )
                                                if (winHasSwarm) {
                                                    Surface(
                                                        shape = RoundedCornerShape(999.dp),
                                                        color = editorial.honeySoft,
                                                        border = BorderStroke(1.dp, editorial.honeyBorder)
                                                    ) {
                                                        Text(
                                                            text = swarmBadgeLabel,
                                                            style = MaterialTheme.typography.labelSmall.copy(fontSize = 10.5.sp),
                                                            color = editorial.honey,
                                                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 1.dp)
                                                        )
                                                    }
                                                }
                                                if (winPermCount > 0) {
                                                    Surface(
                                                        shape = RoundedCornerShape(999.dp),
                                                        color = editorial.honeySoft,
                                                        border = BorderStroke(1.dp, editorial.honeyBorder)
                                                    ) {
                                                        Text(
                                                            text = "🔐 $winPermCount",
                                                            style = MaterialTheme.typography.labelSmall.copy(fontSize = 10.5.sp),
                                                            color = editorial.honey,
                                                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 1.dp)
                                                        )
                                                    }
                                                }
                                                if (win.unreadCount > 0) {
                                                    Surface(
                                                        shape = RoundedCornerShape(999.dp),
                                                        color = editorial.accent
                                                    ) {
                                                        Text(
                                                            text = "${win.unreadCount}",
                                                            style = MaterialTheme.typography.labelSmall.copy(fontSize = 10.5.sp),
                                                            color = editorial.accentFg,
                                                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 1.dp)
                                                        )
                                                    }
                                                }
                                            }

                                            val showProjBadge = uiState.selectedProjectFilter == PROJECT_FILTER_ALL &&
                                                !win.projectName.isNullOrBlank()
                                            Row(
                                                modifier = Modifier.fillMaxWidth(),
                                                verticalAlignment = Alignment.CenterVertically,
                                                horizontalArrangement = Arrangement.spacedBy(5.dp)
                                            ) {
                                                if (showProjBadge) {
                                                    Surface(
                                                        shape = RoundedCornerShape(6.dp),
                                                        color = editorial.surface2,
                                                        border = BorderStroke(1.dp, editorial.border)
                                                    ) {
                                                        Text(
                                                            text = "📁 ${win.projectName}",
                                                            style = MaterialTheme.typography.labelSmall.copy(
                                                                fontSize = 10.sp,
                                                                fontWeight = FontWeight.Medium
                                                            ),
                                                            color = editorial.textMuted,
                                                            maxLines = 1,
                                                            overflow = TextOverflow.Ellipsis,
                                                            modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.dp)
                                                        )
                                                    }
                                                }
                                                Text(
                                                    text = row2Text,
                                                    style = MaterialTheme.typography.labelSmall.copy(
                                                        fontSize = 11.sp,
                                                        fontWeight = if (pulse.status == SessionPulseStatus.IDLE) {
                                                            FontWeight.Normal
                                                        } else {
                                                            FontWeight.Medium
                                                        }
                                                    ),
                                                    color = row2Color,
                                                    maxLines = 1,
                                                    overflow = TextOverflow.Ellipsis,
                                                    modifier = Modifier.weight(1f)
                                                )
                                            }
                                        }

                                        if (selected) {
                                            Icon(
                                                imageVector = Icons.Rounded.Check,
                                                contentDescription = stringResource(R.string.cd_active_session),
                                                tint = editorial.accent,
                                                modifier = Modifier
                                                    .padding(horizontal = 4.dp)
                                                    .size(16.dp)
                                            )
                                        }
                                    }
                                }
                            }
                            item {
                                Spacer(modifier = Modifier.height(6.dp))
                            }
                        }
                    }
                }
            }

            DrawerTab.SETTINGS -> {
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth()
                        .verticalScroll(rememberScrollState())
                        .padding(horizontal = 16.dp, vertical = 14.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    // Card 1: Appearance & Language (Внешний вид и язык) — Zero-Layout-Shift Segmented Switchers
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = editorial.bg,
                        border = BorderStroke(1.dp, editorial.border),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            modifier = Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(9.dp)
                        ) {
                            Text(
                                text = stringResource(R.string.settings_section_appearance_lang),
                                style = MaterialTheme.typography.labelSmall.copy(
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    letterSpacing = 0.4.sp
                                ),
                                color = editorial.textFaint
                            )

                            // Theme: Dark | Light | Auto (weight(1f), 38.dp, single-line)
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                listOf(
                                    "dark" to stringResource(R.string.theme_dark),
                                    "light" to stringResource(R.string.theme_light),
                                    "system" to stringResource(R.string.theme_auto)
                                ).forEach { (id, label) ->
                                    val selected = uiState.themeMode.equals(id, ignoreCase = true)
                                    Surface(
                                        onClick = { onSelectTheme(id) },
                                        shape = RoundedCornerShape(10.dp),
                                        color = if (selected) editorial.accent else editorial.surface2,
                                        border = BorderStroke(1.dp, if (selected) editorial.accent else editorial.border),
                                        modifier = Modifier
                                            .weight(1f)
                                            .height(38.dp)
                                    ) {
                                        Box(
                                            modifier = Modifier
                                                .fillMaxSize()
                                                .padding(horizontal = 4.dp),
                                            contentAlignment = Alignment.Center
                                        ) {
                                            Text(
                                                text = label,
                                                style = MaterialTheme.typography.labelSmall.copy(
                                                    fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium
                                                ),
                                                color = if (selected) editorial.accentFg else editorial.textMuted,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis
                                            )
                                        }
                                    }
                                }
                            }

                            // Language: Русский | English (weight(1f), 38.dp, single-line)
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                listOf(
                                    LanguagePreference.RU to stringResource(R.string.lang_russian),
                                    LanguagePreference.EN to stringResource(R.string.lang_english)
                                ).forEach { (pref, label) ->
                                    val selected = uiState.languagePreference == pref
                                    Surface(
                                        onClick = { onSelectLanguage(pref) },
                                        shape = RoundedCornerShape(10.dp),
                                        color = if (selected) editorial.accent else editorial.surface2,
                                        border = BorderStroke(1.dp, if (selected) editorial.accent else editorial.border),
                                        modifier = Modifier
                                            .weight(1f)
                                            .height(38.dp)
                                    ) {
                                        Box(
                                            modifier = Modifier
                                                .fillMaxSize()
                                                .padding(horizontal = 6.dp),
                                            contentAlignment = Alignment.Center
                                        ) {
                                            Text(
                                                text = label,
                                                style = MaterialTheme.typography.labelSmall.copy(
                                                    fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium
                                                ),
                                                color = if (selected) editorial.accentFg else editorial.textMuted,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Card 2: Chat & Sending (Чат и отправка — Ожидание в окошке как в Antigravity)
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = editorial.bg,
                        border = BorderStroke(1.dp, editorial.border),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            modifier = Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            Text(
                                text = stringResource(R.string.settings_section_chat),
                                style = MaterialTheme.typography.labelSmall.copy(
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    letterSpacing = 0.4.sp
                                ),
                                color = editorial.textFaint
                            )

                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = stringResource(R.string.settings_hold_queued_title),
                                        style = MaterialTheme.typography.labelMedium,
                                        color = editorial.text
                                    )
                                    Text(
                                        text = stringResource(R.string.settings_hold_queued_sub),
                                        style = MaterialTheme.typography.labelSmall,
                                        color = editorial.textMuted
                                    )
                                }
                                Switch(
                                    checked = uiState.holdQueuedMessagesEnabled,
                                    onCheckedChange = onToggleHoldQueuedMessages,
                                    colors = SwitchDefaults.colors(
                                        checkedThumbColor = editorial.accentFg,
                                        checkedTrackColor = editorial.accent
                                    )
                                )
                            }
                        }
                    }

                    // Card 2b: Notifications (Уведомления — пуш с ответом агента как в мессенджере)
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = editorial.bg,
                        border = BorderStroke(1.dp, editorial.border),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            modifier = Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            Text(
                                text = stringResource(R.string.settings_section_notifications),
                                style = MaterialTheme.typography.labelSmall.copy(
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    letterSpacing = 0.4.sp
                                ),
                                color = editorial.textFaint
                            )

                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = stringResource(R.string.settings_notif_replies_title),
                                        style = MaterialTheme.typography.labelMedium,
                                        color = editorial.text
                                    )
                                    Text(
                                        text = stringResource(R.string.settings_notif_replies_sub),
                                        style = MaterialTheme.typography.labelSmall,
                                        color = editorial.textMuted
                                    )
                                }
                                Switch(
                                    checked = uiState.agentReplyNotificationsEnabled,
                                    onCheckedChange = { enabled ->
                                        if (enabled && needsNotifPerm) {
                                            onRequestNotificationPermission()
                                        }
                                        onToggleAgentReplyNotifications(enabled)
                                    },
                                    colors = SwitchDefaults.colors(
                                        checkedThumbColor = editorial.accentFg,
                                        checkedTrackColor = editorial.accent
                                    )
                                )
                            }

                            HorizontalDivider(color = editorial.border)

                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = stringResource(R.string.settings_notif_preview_title),
                                        style = MaterialTheme.typography.labelMedium,
                                        color = if (uiState.agentReplyNotificationsEnabled) {
                                            editorial.text
                                        } else {
                                            editorial.textFaint
                                        }
                                    )
                                    Text(
                                        text = stringResource(R.string.settings_notif_preview_sub),
                                        style = MaterialTheme.typography.labelSmall,
                                        color = if (uiState.agentReplyNotificationsEnabled) {
                                            editorial.textMuted
                                        } else {
                                            editorial.textFaint
                                        }
                                    )
                                }
                                Switch(
                                    checked = uiState.notificationTextPreviewEnabled,
                                    onCheckedChange = onToggleNotificationTextPreview,
                                    enabled = uiState.agentReplyNotificationsEnabled,
                                    colors = SwitchDefaults.colors(
                                        checkedThumbColor = editorial.accentFg,
                                        checkedTrackColor = editorial.accent
                                    )
                                )
                            }
                        }
                    }

                    // Card 3: Security (Безопасность) — EXACT owner-approved wording!
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = editorial.bg,
                        border = BorderStroke(1.dp, editorial.border),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            modifier = Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            Text(
                                text = stringResource(R.string.settings_section_security),
                                style = MaterialTheme.typography.labelSmall.copy(
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    letterSpacing = 0.4.sp
                                ),
                                color = editorial.textFaint
                            )

                            if (canUseBiometrics) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = stringResource(R.string.settings_biometric_unlock),
                                            style = MaterialTheme.typography.labelMedium,
                                            color = editorial.text
                                        )
                                        Text(
                                            text = stringResource(R.string.settings_biometric_sub_ready),
                                            style = MaterialTheme.typography.labelSmall,
                                            color = editorial.textMuted
                                        )
                                    }
                                    Switch(
                                        checked = uiState.biometricLockEnabled,
                                        onCheckedChange = onToggleBiometricLock,
                                        colors = SwitchDefaults.colors(
                                            checkedThumbColor = editorial.accentFg,
                                            checkedTrackColor = editorial.accent
                                        )
                                    )
                                }
                                HorizontalDivider(color = editorial.border)
                            }

                            // Owner-approved background reliability row:
                            // "Работа в фоне без сна" / "Keep active in background"
                            // Subtitle: "Чтобы связь и уведомления не обрывались" / "Prevents sleep from dropping connection & alerts"
                            // Right badge: "Вкл" / "On" when active, else "Включить" / "Enable"
                            Surface(
                                onClick = {
                                    if (!batteryExempt) {
                                        openBatteryOptimizationExemption(activity)
                                    } else if (needsNotifPerm) {
                                        onRequestNotificationPermission()
                                    }
                                },
                                enabled = !bgReady,
                                shape = RoundedCornerShape(10.dp),
                                color = Color.Transparent,
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(vertical = 2.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = stringResource(R.string.settings_bg_keep_active),
                                            style = MaterialTheme.typography.labelMedium,
                                            color = editorial.text
                                        )
                                        Text(
                                            text = stringResource(R.string.settings_bg_keep_active_sub),
                                            style = MaterialTheme.typography.labelSmall,
                                            color = editorial.textMuted
                                        )
                                    }
                                    Surface(
                                        shape = RoundedCornerShape(8.dp),
                                        color = if (bgReady) editorial.green.copy(alpha = 0.16f) else editorial.honeySoft,
                                        border = BorderStroke(
                                            1.dp,
                                            if (bgReady) editorial.green.copy(alpha = 0.45f) else editorial.honeyBorder
                                        )
                                    ) {
                                        Text(
                                            text = stringResource(
                                                if (bgReady) R.string.settings_badge_on else R.string.settings_badge_enable
                                            ),
                                            style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.SemiBold),
                                            color = if (bgReady) editorial.green else editorial.honey,
                                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                                        )
                                    }
                                }
                            }

                            if (!batteryExempt && needsNotifPerm) {
                                OutlinedButton(
                                    onClick = onRequestNotificationPermission,
                                    shape = RoundedCornerShape(10.dp),
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Text(
                                        text = stringResource(R.string.settings_allow_notifications),
                                        style = MaterialTheme.typography.labelSmall
                                    )
                                }
                            }
                        }
                    }

                    // Card 4: About (Приложение)
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = editorial.bg,
                        border = BorderStroke(1.dp, editorial.border),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            modifier = Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Text(
                                text = stringResource(R.string.settings_section_about),
                                style = MaterialTheme.typography.labelSmall.copy(
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    letterSpacing = 0.4.sp
                                ),
                                color = editorial.textFaint
                            )

                            Surface(
                                onClick = onCheckForUpdate,
                                enabled = !uiState.isCheckingUpdate,
                                shape = RoundedCornerShape(10.dp),
                                color = editorial.surface2,
                                border = BorderStroke(1.dp, editorial.border),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(horizontal = 11.dp, vertical = 9.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = stringResource(R.string.settings_check_apk_update),
                                            style = MaterialTheme.typography.labelMedium,
                                            color = editorial.text
                                        )
                                        if (!uiState.updateStatusText.isNullOrBlank()) {
                                            Text(
                                                text = uiState.updateStatusText,
                                                style = MaterialTheme.typography.labelSmall,
                                                color = editorial.textMuted,
                                                maxLines = 2,
                                                overflow = TextOverflow.Ellipsis
                                            )
                                        }
                                    }
                                    if (uiState.isCheckingUpdate) {
                                        CircularProgressIndicator(
                                            modifier = Modifier.size(16.dp),
                                            strokeWidth = 2.dp,
                                            color = editorial.accent
                                        )
                                    } else {
                                        Surface(
                                            shape = RoundedCornerShape(7.dp),
                                            color = editorial.surface
                                        ) {
                                            Text(
                                                text = "v${BuildConfig.VERSION_NAME}",
                                                style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                                                color = editorial.textMuted,
                                                modifier = Modifier.padding(horizontal = 7.dp, vertical = 3.dp)
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Destructive Bottom Action: Unpair Device + Clean MIT Version Footer
                    Surface(
                        onClick = onRequestUnpair,
                        shape = RoundedCornerShape(14.dp),
                        color = editorial.dangerSoft,
                        border = BorderStroke(1.dp, editorial.danger.copy(alpha = 0.55f)),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 11.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = stringResource(R.string.settings_unpair_device),
                                style = MaterialTheme.typography.labelMedium,
                                color = editorial.danger
                            )
                        }
                    }

                    Text(
                        text = stringResource(R.string.settings_footer_version_mit, BuildConfig.VERSION_NAME),
                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                        color = editorial.textFaint,
                        textAlign = TextAlign.Center,
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(top = 2.dp, bottom = 10.dp)
                    )
                }
            }
        }
    }
}

@Composable
private fun DrawerProjectFilterPill(
    label: String,
    selected: Boolean,
    onClick: () -> Unit
) {
    val editorial = LocalEditorialPalette.current
    Surface(
        onClick = onClick,
        shape = RoundedCornerShape(999.dp),
        color = if (selected) editorial.accent else editorial.bg,
        border = BorderStroke(1.dp, if (selected) editorial.accent else editorial.border)
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall.copy(
                fontSize = 11.5.sp,
                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium
            ),
            color = if (selected) editorial.accentFg else editorial.textMuted,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.padding(horizontal = 11.dp, vertical = 6.dp)
        )
    }
}

@Composable
private fun WorkspacePickerDialog(
    projects: List<ProjectSummaryDto>,
    selectedProjectFilter: String,
    roots: List<WorkspaceRootDto>,
    onSelectProject: (String) -> Unit,
    onSelectCwd: (String) -> Unit,
    onDismiss: () -> Unit
) {
    val editorial = LocalEditorialPalette.current
    val fallbackProject = stringResource(R.string.dialog_workspace_project_fallback)
    val hasProjects = projects.isNotEmpty()
    val generalHighlighted = !hasProjects || selectedProjectFilter == PROJECT_FILTER_GENERAL

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = editorial.surface,
        titleContentColor = editorial.text,
        title = {
            Text(
                text = stringResource(
                    if (hasProjects) R.string.dialog_session_title else R.string.dialog_workspace_title
                ),
                style = MaterialTheme.typography.titleMedium
            )
        },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                if (hasProjects) {
                    Text(
                        text = stringResource(R.string.dialog_session_sub),
                        style = MaterialTheme.typography.bodySmall,
                        color = editorial.textMuted,
                        modifier = Modifier.padding(bottom = 2.dp)
                    )
                    projects.forEachIndexed { index, proj ->
                        val highlighted = selectedProjectFilter == proj.projectKey ||
                            (selectedProjectFilter == PROJECT_FILTER_ALL && index == 0)
                        Surface(
                            onClick = { onSelectProject(proj.projectKey) },
                            shape = RoundedCornerShape(12.dp),
                            color = if (highlighted) editorial.accentSoft else editorial.bg,
                            border = BorderStroke(
                                1.dp,
                                if (highlighted) editorial.accent else editorial.border
                            ),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(
                                modifier = Modifier.padding(12.dp),
                                verticalArrangement = Arrangement.spacedBy(3.dp)
                            ) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    Text(
                                        text = "📁 ${proj.name}",
                                        style = MaterialTheme.typography.titleSmall,
                                        color = editorial.text,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                        modifier = Modifier
                                            .weight(1f)
                                            .padding(end = 8.dp)
                                    )
                                    Surface(
                                        shape = RoundedCornerShape(999.dp),
                                        color = editorial.surface2,
                                        border = BorderStroke(1.dp, editorial.border)
                                    ) {
                                        Text(
                                            text = stringResource(
                                                R.string.dialog_session_project_badge,
                                                proj.chatCount
                                            ),
                                            style = MaterialTheme.typography.labelSmall.copy(fontSize = 10.5.sp),
                                            color = editorial.textMuted,
                                            modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp)
                                        )
                                    }
                                }
                                Text(
                                    text = stringResource(R.string.dialog_session_project_sub, proj.name),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = editorial.textMuted,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                    }
                }

                Surface(
                    onClick = { onSelectCwd("") },
                    shape = RoundedCornerShape(12.dp),
                    color = if (generalHighlighted) editorial.accentSoft else editorial.bg,
                    border = BorderStroke(1.dp, if (generalHighlighted) editorial.accent else editorial.border),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(3.dp)
                    ) {
                        Text(
                            text = if (hasProjects) {
                                "💬 ${stringResource(R.string.dialog_session_general_title)}"
                            } else {
                                stringResource(R.string.dialog_workspace_general)
                            },
                            style = MaterialTheme.typography.titleSmall,
                            color = editorial.text
                        )
                        Text(
                            text = stringResource(
                                if (hasProjects) R.string.dialog_session_general_sub else R.string.dialog_workspace_general_sub
                            ),
                            style = MaterialTheme.typography.labelSmall,
                            color = editorial.textMuted
                        )
                    }
                }

                if (roots.size > 1) {
                    roots.forEach { root ->
                        Surface(
                            onClick = { onSelectCwd(root.path) },
                            shape = RoundedCornerShape(12.dp),
                            color = editorial.bg,
                            border = BorderStroke(1.dp, editorial.border),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(modifier = Modifier.padding(11.dp)) {
                                Text(
                                    text = root.label.ifBlank { fallbackProject },
                                    style = MaterialTheme.typography.titleSmall,
                                    color = editorial.text
                                )
                                Text(
                                    text = root.path,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = editorial.textMuted,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.action_cancel), color = editorial.textMuted)
            }
        }
    )
}

@Composable
private fun BiometricLockScreen(
    serverName: String,
    errorMessage: String?,
    onUnlockClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val editorial = LocalEditorialPalette.current
    LaunchedEffect(Unit) {
        onUnlockClick()
    }

    Box(
        modifier = modifier
            .fillMaxSize()
            .background(editorial.bg)
            .padding(24.dp),
        contentAlignment = Alignment.Center
    ) {
        Surface(
            shape = RoundedCornerShape(24.dp),
            color = editorial.surface,
            border = BorderStroke(1.dp, editorial.borderStrong),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier.padding(horizontal = 24.dp, vertical = 28.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                Surface(
                    shape = CircleShape,
                    color = editorial.accentSoft,
                    modifier = Modifier.size(68.dp)
                ) {
                    Box(contentAlignment = Alignment.Center) {
                        Icon(
                            imageVector = Icons.Rounded.Fingerprint,
                            contentDescription = null,
                            tint = editorial.accent,
                            modifier = Modifier.size(38.dp)
                        )
                    }
                }
                Text(
                    text = stringResource(R.string.biometric_lock_title),
                    style = MaterialTheme.typography.titleMedium.copy(fontSize = 19.sp),
                    fontWeight = FontWeight.SemiBold,
                    color = editorial.text,
                    textAlign = TextAlign.Center
                )
                Text(
                    text = stringResource(R.string.biometric_lock_body, serverName),
                    style = MaterialTheme.typography.bodySmall,
                    color = editorial.textMuted,
                    textAlign = TextAlign.Center
                )
                if (!errorMessage.isNullOrBlank()) {
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = editorial.dangerSoft,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = errorMessage,
                            style = MaterialTheme.typography.bodySmall,
                            color = editorial.danger,
                            textAlign = TextAlign.Center,
                            modifier = Modifier.padding(10.dp)
                        )
                    }
                }
                Button(
                    onClick = onUnlockClick,
                    shape = RoundedCornerShape(14.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = editorial.accent,
                        contentColor = editorial.accentFg
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(50.dp)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Fingerprint,
                        contentDescription = null,
                        modifier = Modifier.size(20.dp)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(stringResource(R.string.biometric_unlock_btn), fontWeight = FontWeight.SemiBold)
                }
            }
        }
    }
}

// =========================================================================
// Pure Unit-Tested Drawer Formatting Helpers (v1.0.0 RU/EN, Zero Noise)
// =========================================================================

/**
 * Formats the compact relative activity badge for idle/running drawer rows
 * in Russian or English (`сейчас`/`now`, `5 мин`/`5m`, `5 ч`/`5h`, `вчера`/`yesterday`, `2 д`/`2d`, `∷`).
 */
internal fun formatChatRelativeTimeBadge(
    updatedAtMs: Long,
    runState: String,
    nowMs: Long = System.currentTimeMillis(),
    isRussian: Boolean = true
): String {
    if (runState.equals("running", ignoreCase = true)) return "∷"
    if (updatedAtMs <= 0L) return ""
    val diffMs = (nowMs - updatedAtMs).coerceAtLeast(0L)
    val mins = diffMs / 60_000L
    return when {
        mins < 1L -> if (isRussian) "сейчас" else "now"
        mins < 60L -> if (isRussian) "$mins мин" else "${mins}m"
        mins < 24L * 60L -> if (isRussian) "${mins / 60L} ч" else "${mins / 60L}h"
        mins < 48L * 60L -> if (isRussian) "вчера" else "yesterday"
        else -> if (isRussian) "${mins / (24L * 60L)} д" else "${mins / (24L * 60L)}d"
    }
}

/**
 * Returns true when `cwdDisplay` represents a workspace-free general chat label,
 * defensively stripping any legacy `"Ноутбук · "` prefix.
 */
internal fun isGeneralChatCwdDisplay(cwdDisplay: String): Boolean {
    val norm = stripLegacyLaptopPrefix(cwdDisplay).trim().lowercase()
    return norm.isEmpty() ||
        norm == "общий диалог" ||
        norm == "general chat" ||
        norm == "desktop" ||
        norm == "быстрый чат" ||
        norm == "quick chat"
}

/**
 * Localized short access policy label for drawer session subtitles.
 */
internal fun formatLocalizedPolicyLabel(
    policy: String,
    isRussian: Boolean = true
): String = when (policy.trim().lowercase()) {
    "review" -> if (isRussian) "Проверка" else "Review"
    "auto" -> if (isRussian) "Авто" else "Auto"
    "turbo" -> "⚡ Turbo"
    else -> if (isRussian) "Стандарт" else "Default"
}

/**
 * Builds the clean secondary line for each session card in the Chats drawer:
 * strictly `Model · Policy · Time` (without sync-mode or device-prefix clutter).
 */
internal fun formatWindowDrawerSubtitle(
    win: WindowSummaryDto,
    nowMs: Long = System.currentTimeMillis(),
    isRussian: Boolean = true,
    includeTime: Boolean = true
): String {
    val modelLabel = formatModelDisplayName(win.model, win.availableModels, isRussian = isRussian)
    val policyLabel = formatLocalizedPolicyLabel(win.policy, isRussian = isRussian)
    val parts = mutableListOf(modelLabel, policyLabel)
    if (includeTime) {
        val ts = win.effectiveLastActivityAt
        if (ts > 0L) {
            val timeBadge = formatChatRelativeTimeBadge(
                updatedAtMs = ts,
                runState = "idle",
                nowMs = nowMs,
                isRussian = isRussian
            )
            if (timeBadge.isNotBlank()) parts += timeBadge
        }
    }
    return parts.joinToString(" · ")
}
