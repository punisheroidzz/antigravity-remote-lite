package app.antigravity.remote.ui.theme

import android.app.Activity
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp
import androidx.core.view.WindowCompat

// =========================================================================
// LivingHiveScreen Palette (100% Preserved for Zero-Edit LivingHiveScreen.kt)
// =========================================================================

@Immutable
data class HiveThemePalette(
    val isLight: Boolean,
    val hiveGlowInner: Color,
    val latticeStroke: Color,
    val hexCellFill: Color,
    val hexHubFill: Color,
    val hexBorderIdle: Color,
    val honeyTop: Color,
    val honeyMid: Color,
    val honeyBottom: Color,
    val honeyDoneTop: Color,
    val honeyDoneMid: Color,
    val honeyDoneBottom: Color,
    val labelPillBg: Color,
    val labelText: Color,
    val pctText: Color,
    val pctDoneText: Color,
    val beeShadow: Color,
    val tagPillBg: Color,
    val tagPillText: Color,
    val successAccent: Color,
    val warningAccent: Color,
    val dangerAccent: Color
)

val DarkHivePalette = HiveThemePalette(
    isLight = false,
    hiveGlowInner = Color(0x2EF59E0B),
    latticeStroke = Color(0x12FBBF24),
    hexCellFill = Color(0xD11A1E26),
    hexHubFill = Color(0xC72A1F12),
    hexBorderIdle = Color(0x42FBBF24),
    honeyTop = Color(0xADFBBF24),
    honeyMid = Color(0xB8D97706),
    honeyBottom = Color(0xD992400E),
    honeyDoneTop = Color(0xD1FBBF24),
    honeyDoneMid = Color(0xD1D97706),
    honeyDoneBottom = Color(0xE692400E),
    labelPillBg = Color(0xB80F172A),
    labelText = Color(0xFFF8FAFC),
    pctText = Color(0xFFFEF08A),
    pctDoneText = Color(0xFF6EE7B7),
    beeShadow = Color(0x5C000000),
    tagPillBg = Color(0xDB0F172A),
    tagPillText = Color(0xFFF8FAFC),
    successAccent = Color(0xFF10B981),
    warningAccent = Color(0xFFF59E0B),
    dangerAccent = Color(0xFFEF4444)
)

val LightHivePalette = HiveThemePalette(
    isLight = true,
    hiveGlowInner = Color(0x29F59E0B),
    latticeStroke = Color(0x1AB45309),
    hexCellFill = Color(0xD1FFFBEB),
    hexHubFill = Color(0xB8FEF3C7),
    hexBorderIdle = Color(0x52B45309),
    honeyTop = Color(0xD1FDE047),
    honeyMid = Color(0xC7F59E0B),
    honeyBottom = Color(0xCCB45309),
    honeyDoneTop = Color(0xEBFCD34D),
    honeyDoneMid = Color(0xE0F59E0B),
    honeyDoneBottom = Color(0xE6D97706),
    labelPillBg = Color(0xC7FFFFFF),
    labelText = Color(0xFF1E293B),
    pctText = Color(0xFF78350F),
    pctDoneText = Color(0xFF047857),
    beeShadow = Color(0x2E451A03),
    tagPillBg = Color(0xE6FFFFFF),
    tagPillText = Color(0xFF0F172A),
    successAccent = Color(0xFF059669),
    warningAccent = Color(0xFFD97706),
    dangerAccent = Color(0xFFDC2626)
)

val LocalHivePalette = staticCompositionLocalOf { DarkHivePalette }

// =========================================================================
// Warm Editorial Palette (Dark Graphite & Light Parchment, Approved Mockup)
// =========================================================================

@Immutable
data class EditorialThemePalette(
    val isDark: Boolean,
    val bg: Color,
    val surface: Color,
    val surface2: Color,
    val surface3: Color,
    val codeBg: Color,
    val codeFg: Color,
    val border: Color,
    val borderStrong: Color,
    val text: Color,
    val textMuted: Color,
    val textFaint: Color,
    val accent: Color,
    val accentSoft: Color,
    val accentFg: Color,
    val honey: Color,
    val honeySoft: Color,
    val honeyBorder: Color,
    val green: Color,
    val greenSoft: Color,
    val danger: Color,
    val dangerSoft: Color,
    val scrim: Color
)

val DarkEditorialPalette = EditorialThemePalette(
    isDark = true,
    bg = Color(0xFF191917),
    surface = Color(0xFF23221F),
    surface2 = Color(0xFF2B2A26),
    surface3 = Color(0xFF33312C),
    codeBg = Color(0xFF141412),
    codeFg = Color(0xFFF4C4B0),
    border = Color(0x14FFFFFF),
    borderStrong = Color(0x26FFFFFF),
    text = Color(0xFFF2EFE9),
    textMuted = Color(0xFFA6A298),
    textFaint = Color(0xFF7D7A72),
    accent = Color(0xFFD97757),
    accentSoft = Color(0x29D97757),
    accentFg = Color(0xFFFFFFFF),
    honey = Color(0xFFE5A93C),
    honeySoft = Color(0x24E5A93C),
    honeyBorder = Color(0x52E5A93C),
    green = Color(0xFF5FB381),
    greenSoft = Color(0x245FB381),
    danger = Color(0xFFE56B6F),
    dangerSoft = Color(0x24E56B6F),
    scrim = Color(0xA60A0A09)
)

val LightEditorialPalette = EditorialThemePalette(
    isDark = false,
    bg = Color(0xFFFAF9F5),
    surface = Color(0xFFFFFFFF),
    surface2 = Color(0xFFF2F0E8),
    surface3 = Color(0xFFE8E5DA),
    codeBg = Color(0xFFF3F1EA),
    codeFg = Color(0xFF9A3F23),
    border = Color(0x141F1E1C),
    borderStrong = Color(0x291F1E1C),
    text = Color(0xFF1F1E1C),
    textMuted = Color(0xFF6B6860),
    textFaint = Color(0xFF8E8B82),
    accent = Color(0xFFC96442),
    accentSoft = Color(0x1FC96442),
    accentFg = Color(0xFFFFFFFF),
    honey = Color(0xFFB97A12),
    honeySoft = Color(0x24D4942A),
    honeyBorder = Color(0x52B97A12),
    green = Color(0xFF287D4E),
    greenSoft = Color(0x1F287D4E),
    danger = Color(0xFFC8464B),
    dangerSoft = Color(0x1CC8464B),
    scrim = Color(0x6B1F1E1C)
)

val LocalEditorialPalette = staticCompositionLocalOf { DarkEditorialPalette }

private val DarkColorScheme = darkColorScheme(
    primary = Color(0xFFD97757),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFF42261C),
    onPrimaryContainer = Color(0xFFFFDDD1),
    secondary = Color(0xFFE5A93C),
    onSecondary = Color(0xFF241700),
    secondaryContainer = Color(0xFF3E2E10),
    onSecondaryContainer = Color(0xFFFFE0A3),
    tertiary = Color(0xFF5FB381),
    onTertiary = Color(0xFF0A2416),
    background = Color(0xFF191917),
    onBackground = Color(0xFFF2EFE9),
    surface = Color(0xFF23221F),
    onSurface = Color(0xFFF2EFE9),
    surfaceVariant = Color(0xFF2B2A26),
    onSurfaceVariant = Color(0xFFA6A298),
    surfaceContainerLowest = Color(0xFF141412),
    surfaceContainerLow = Color(0xFF1E1D1A),
    surfaceContainer = Color(0xFF23221F),
    surfaceContainerHigh = Color(0xFF2B2A26),
    surfaceContainerHighest = Color(0xFF33312C),
    outline = Color(0xFF47443D),
    outlineVariant = Color(0xFF33312C),
    error = Color(0xFFE56B6F),
    onError = Color(0xFF300B0D),
    errorContainer = Color(0xFF4A1B1E),
    onErrorContainer = Color(0xFFFFD9DA)
)

private val LightColorScheme = lightColorScheme(
    primary = Color(0xFFC96442),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFF9E5DC),
    onPrimaryContainer = Color(0xFF522111),
    secondary = Color(0xFFB97A12),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFFAF0D7),
    onSecondaryContainer = Color(0xFF543502),
    tertiary = Color(0xFF287D4E),
    onTertiary = Color(0xFFFFFFFF),
    background = Color(0xFFFAF9F5),
    onBackground = Color(0xFF1F1E1C),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF1F1E1C),
    surfaceVariant = Color(0xFFF2F0E8),
    onSurfaceVariant = Color(0xFF6B6860),
    surfaceContainerLowest = Color(0xFFFFFFFF),
    surfaceContainerLow = Color(0xFFF7F5EE),
    surfaceContainer = Color(0xFFF2F0E8),
    surfaceContainerHigh = Color(0xFFEBE8DE),
    surfaceContainerHighest = Color(0xFFE2DED2),
    outline = Color(0xFFC7C3B8),
    outlineVariant = Color(0xFFE5E2D9),
    error = Color(0xFFC8464B),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFFCE4E5),
    onErrorContainer = Color(0xFF6B181B)
)

private val AntigravityTypography = Typography(
    titleMedium = TextStyle(fontSize = 16.sp, fontWeight = FontWeight.SemiBold, lineHeight = 22.sp),
    titleSmall = TextStyle(fontSize = 14.sp, fontWeight = FontWeight.SemiBold, lineHeight = 20.sp),
    bodyLarge = TextStyle(fontSize = 15.sp, fontWeight = FontWeight.Normal, lineHeight = 23.sp),
    bodyMedium = TextStyle(fontSize = 14.5.sp, fontWeight = FontWeight.Normal, lineHeight = 22.sp),
    bodySmall = TextStyle(fontSize = 12.5.sp, fontWeight = FontWeight.Normal, lineHeight = 18.sp),
    labelLarge = TextStyle(fontSize = 13.5.sp, fontWeight = FontWeight.SemiBold, lineHeight = 18.sp),
    labelMedium = TextStyle(fontSize = 12.sp, fontWeight = FontWeight.SemiBold, lineHeight = 16.sp),
    labelSmall = TextStyle(fontSize = 11.5.sp, fontWeight = FontWeight.Medium, lineHeight = 15.sp)
)

@Composable
fun AntigravityRemoteTheme(
    themeMode: String = "system",
    content: @Composable () -> Unit
) {
    val isDark = when (themeMode.lowercase()) {
        "dark" -> true
        "light" -> false
        else -> isSystemInDarkTheme()
    }
    val colorScheme = if (isDark) DarkColorScheme else LightColorScheme
    val hivePalette = if (isDark) DarkHivePalette else LightHivePalette
    val editorialPalette = if (isDark) DarkEditorialPalette else LightEditorialPalette

    val view = LocalView.current
    if (!view.isInEditMode) {
        SideEffect {
            val window = (view.context as? Activity)?.window ?: return@SideEffect
            val insetsController = WindowCompat.getInsetsController(window, view)
            insetsController.isAppearanceLightStatusBars = !isDark
            insetsController.isAppearanceLightNavigationBars = !isDark
        }
    }

    CompositionLocalProvider(
        LocalHivePalette provides hivePalette,
        LocalEditorialPalette provides editorialPalette
    ) {
        MaterialTheme(
            colorScheme = colorScheme,
            typography = AntigravityTypography,
            content = content
        )
    }
}
