package app.antigravity.remote.i18n

import android.content.Context
import android.content.ContextWrapper
import android.content.res.AssetManager
import android.content.res.Configuration
import android.content.res.Resources
import java.util.Locale

enum class LanguagePreference(val code: String) {
    RU("ru"),
    EN("en");

    fun toLocale(): Locale = if (this == RU) Locale("ru") else Locale.ENGLISH

    val isRussian: Boolean
        get() = this == RU

    companion object {
        fun fromStored(raw: String?): LanguagePreference? = when (raw?.trim()?.lowercase(Locale.ROOT)) {
            "ru" -> RU
            "en" -> EN
            else -> null
        }

        fun defaultFromLocale(locale: Locale = Locale.getDefault()): LanguagePreference =
            if (locale.language.equals("ru", ignoreCase = true)) RU else EN

        fun resolve(stored: String?, locale: Locale = Locale.getDefault()): LanguagePreference =
            fromStored(stored) ?: defaultFromLocale(locale)
    }
}

/**
 * Non-Activity localized resource context for Services / ViewModels (`NotificationManager`, snackbars).
 * NOTE: Never pass raw `createConfigurationContext` directly to Compose `LocalContext`, as `ContextImpl`
 * severs the `ContextWrapper` chain to `ComponentActivity` (`ActivityResultRegistryOwner`, `OnBackPressedDispatcherOwner`).
 */
fun Context.forLocale(
    language: LanguagePreference,
    baseConfig: Configuration? = null
): Context {
    val cfg = Configuration(baseConfig ?: resources.configuration)
    cfg.setLocale(language.toLocale())
    return createConfigurationContext(cfg)
}

/**
 * Activity-preserving `ContextWrapper` for Jetpack Compose `LocalContext`:
 * keeps the `ContextWrapper -> FragmentActivity` chain, `Window` token, `WindowManager`, and
 * `startActivity` intact while serving localized `Resources` / `AssetManager` for `stringResource(...)`.
 */
class LocalizedActivityContextWrapper(
    base: Context,
    private val localizedConfigContext: Context
) : ContextWrapper(base) {
    override fun getResources(): Resources = localizedConfigContext.resources

    override fun getAssets(): AssetManager = localizedConfigContext.assets

    override fun createConfigurationContext(overrideConfiguration: Configuration): Context =
        localizedConfigContext.createConfigurationContext(overrideConfiguration)
}

fun Context.wrapActivityForLocale(
    language: LanguagePreference,
    baseConfig: Configuration? = null
): LocalizedActivityContextWrapper =
    LocalizedActivityContextWrapper(
        base = this,
        localizedConfigContext = forLocale(language, baseConfig)
    )
