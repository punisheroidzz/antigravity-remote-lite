package app.antigravity.remote.security

import android.content.Context
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import app.antigravity.remote.data.BridgeConnectionConfig
import app.antigravity.remote.data.DiscoveryBundleParser
import app.antigravity.remote.data.DiscoveryBundleV3Dto
import app.antigravity.remote.data.WireJson
import com.google.crypto.tink.Aead
import com.google.crypto.tink.KeyTemplates
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.aead.AeadConfig
import com.google.crypto.tink.integration.android.AndroidKeysetManager
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import java.nio.charset.StandardCharsets
import java.util.Base64

private val Context.vaultDataStore by preferencesDataStore(name = "ag_remote_vault")

/**
 * Hardware-backed encrypted credential store using Jetpack DataStore + Google Tink AEAD (AES256-GCM).
 * Replaces deprecated EncryptedSharedPreferences and works cleanly from minSdk 26 (Android 8.0+) onward.
 */
class SecureVault(private val context: Context) {

    private val appContext = context.applicationContext
    private val configKey = stringPreferencesKey("encrypted_bridge_config_v1")
    private val offlineCacheKey = stringPreferencesKey("encrypted_offline_cache_v1")
    private val savedDiscoveryBundleKey = stringPreferencesKey("saved_discovery_bundle_v1")
    private val themeModeKey = stringPreferencesKey("ui_theme_mode_v1")
    private val languageKey = stringPreferencesKey("ui_language_v1")
    private val biometricLockKey = booleanPreferencesKey("biometric_lock_enabled_v1")
    private val holdQueuedMessagesKey = booleanPreferencesKey("hold_queued_messages_v1")
    private val agentReplyNotifsKey = booleanPreferencesKey("agent_reply_notifs_v1")
    private val notifTextPreviewKey = booleanPreferencesKey("notif_text_preview_v1")
    private val revertModalConversationOnlyKey = booleanPreferencesKey("revert_modal_conversation_only_v1")
    private val aead: Aead by lazy { initAead() }

    private fun initAead(): Aead {
        AeadConfig.register()
        return try {
            buildKeysetAead()
        } catch (_: Exception) {
            // Recover gracefully if Keystore keyset became corrupted after OEM OS upgrade
            appContext.getSharedPreferences(TINK_PREF_FILE, Context.MODE_PRIVATE).edit().clear().apply()
            buildKeysetAead()
        }
    }

    private fun buildKeysetAead(): Aead {
        val handle = AndroidKeysetManager.Builder()
            .withSharedPref(appContext, TINK_KEYSET_NAME, TINK_PREF_FILE)
            .withKeyTemplate(KeyTemplates.get("AES256_GCM"))
            .withMasterKeyUri(MASTER_KEY_URI)
            .build()
            .keysetHandle
        return handle.getPrimitive(RegistryConfiguration.get(), Aead::class.java)
    }

    val configFlow: Flow<BridgeConnectionConfig?> = appContext.vaultDataStore.data.map { prefs ->
        val encoded = prefs[configKey] ?: return@map null
        decryptConfig(encoded)
    }

    suspend fun loadConfig(): BridgeConnectionConfig? = configFlow.first()

    suspend fun saveConfig(config: BridgeConnectionConfig) {
        val json = WireJson.encodeToString(BridgeConnectionConfig.serializer(), config)
        val cipher = aead.encrypt(json.toByteArray(StandardCharsets.UTF_8), ASSOCIATED_DATA)
        val encoded = Base64.getEncoder().encodeToString(cipher)
        appContext.vaultDataStore.edit { prefs ->
            prefs[configKey] = encoded
        }
    }

    suspend fun clearConfig() {
        appContext.vaultDataStore.edit { prefs ->
            prefs.remove(configKey)
            prefs.remove(offlineCacheKey)
            prefs.remove(biometricLockKey)
        }
    }

    suspend fun saveOfflineCache(json: String) {
        runCatching {
            val cipher = aead.encrypt(json.toByteArray(StandardCharsets.UTF_8), CACHE_ASSOCIATED_DATA)
            val encoded = Base64.getEncoder().encodeToString(cipher)
            appContext.vaultDataStore.edit { prefs ->
                prefs[offlineCacheKey] = encoded
            }
        }
    }

    suspend fun loadOfflineCache(): String? {
        val encoded = appContext.vaultDataStore.data.map { it[offlineCacheKey] }.first() ?: return null
        return runCatching {
            val cipher = Base64.getDecoder().decode(encoded)
            val plain = aead.decrypt(cipher, CACHE_ASSOCIATED_DATA)
            String(plain, StandardCharsets.UTF_8)
        }.getOrNull()
    }

    suspend fun clearOfflineCache() {
        appContext.vaultDataStore.edit { prefs ->
            prefs.remove(offlineCacheKey)
        }
    }

    val themeModeFlow: Flow<String> = appContext.vaultDataStore.data.map { prefs ->
        prefs[themeModeKey] ?: "system"
    }

    suspend fun saveThemeMode(mode: String) {
        appContext.vaultDataStore.edit { prefs ->
            prefs[themeModeKey] = mode
        }
    }

    val languageFlow: Flow<String?> = appContext.vaultDataStore.data.map { prefs ->
        prefs[languageKey]
    }

    suspend fun saveLanguage(code: String) {
        appContext.vaultDataStore.edit { prefs ->
            prefs[languageKey] = code
        }
    }

    suspend fun saveDiscoveryBundle(rawJson: String) {
        val cipher = aead.encrypt(rawJson.toByteArray(StandardCharsets.UTF_8), DISCOVERY_BUNDLE_ASSOCIATED_DATA)
        val encoded = Base64.getEncoder().encodeToString(cipher)
        appContext.vaultDataStore.edit { prefs ->
            prefs[savedDiscoveryBundleKey] = encoded
        }
    }

    suspend fun loadDiscoveryBundle(): DiscoveryBundleV3Dto? {
        val encoded = appContext.vaultDataStore.data.map { it[savedDiscoveryBundleKey] }.first() ?: return null
        return runCatching {
            val cipher = Base64.getDecoder().decode(encoded)
            val plain = aead.decrypt(cipher, DISCOVERY_BUNDLE_ASSOCIATED_DATA)
            DiscoveryBundleParser.parse(String(plain, StandardCharsets.UTF_8))
        }.getOrNull()
    }

    suspend fun clearSavedDiscoveryBundle() {
        appContext.vaultDataStore.edit { prefs ->
            prefs.remove(savedDiscoveryBundleKey)
        }
    }

    val biometricLockFlow: Flow<Boolean> = appContext.vaultDataStore.data.map { prefs ->
        prefs[biometricLockKey] ?: false
    }

    suspend fun saveBiometricLockEnabled(enabled: Boolean) {
        appContext.vaultDataStore.edit { prefs ->
            prefs[biometricLockKey] = enabled
        }
    }

    val holdQueuedMessagesFlow: Flow<Boolean> = appContext.vaultDataStore.data.map { prefs ->
        prefs[holdQueuedMessagesKey] ?: true
    }

    suspend fun saveHoldQueuedMessagesEnabled(enabled: Boolean) {
        appContext.vaultDataStore.edit { prefs ->
            prefs[holdQueuedMessagesKey] = enabled
        }
    }

    val agentReplyNotificationsFlow: Flow<Boolean> = appContext.vaultDataStore.data.map { prefs ->
        prefs[agentReplyNotifsKey] ?: true
    }

    suspend fun saveAgentReplyNotificationsEnabled(enabled: Boolean) {
        appContext.vaultDataStore.edit { prefs ->
            prefs[agentReplyNotifsKey] = enabled
        }
    }

    val notificationTextPreviewFlow: Flow<Boolean> = appContext.vaultDataStore.data.map { prefs ->
        prefs[notifTextPreviewKey] ?: true
    }

    suspend fun saveNotificationTextPreviewEnabled(enabled: Boolean) {
        appContext.vaultDataStore.edit { prefs ->
            prefs[notifTextPreviewKey] = enabled
        }
    }

    val revertModalConversationOnlyFlow: Flow<Boolean> = appContext.vaultDataStore.data.map { prefs ->
        prefs[revertModalConversationOnlyKey] ?: false
    }

    suspend fun saveRevertModalConversationOnly(value: Boolean) {
        appContext.vaultDataStore.edit { prefs ->
            prefs[revertModalConversationOnlyKey] = value
        }
    }

    private fun decryptConfig(encoded: String): BridgeConnectionConfig? = runCatching {
        val cipher = Base64.getDecoder().decode(encoded)
        val plain = aead.decrypt(cipher, ASSOCIATED_DATA)
        val json = String(plain, StandardCharsets.UTF_8)
        WireJson.decodeFromString(BridgeConnectionConfig.serializer(), json)
    }.getOrNull()

    companion object {
        private const val TINK_PREF_FILE = "ag_remote_tink_keyset_prefs"
        private const val TINK_KEYSET_NAME = "ag_remote_aead_keyset"
        private const val MASTER_KEY_URI = "android-keystore://antigravity_remote_master_key"
        private val ASSOCIATED_DATA = "antigravity-remote-lite-v1".toByteArray(StandardCharsets.UTF_8)
        private val CACHE_ASSOCIATED_DATA = "antigravity-remote-cache-v1".toByteArray(StandardCharsets.UTF_8)
        private val DISCOVERY_BUNDLE_ASSOCIATED_DATA = "antigravity-remote-discovery-v1".toByteArray(StandardCharsets.UTF_8)
    }
}
