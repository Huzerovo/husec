package dev.husec.authenticator.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val Dark = darkColorScheme(
    primary = Color(0xFF6FD3C7),
    onPrimary = Color(0xFF00201C),
    secondary = Color(0xFF9CCBC4),
    background = Color(0xFF0B0F14),
    surface = Color(0xFF121820),
    surfaceVariant = Color(0xFF1B2430),
    error = Color(0xFFFFB4A9),
)

private val Light = lightColorScheme(
    primary = Color(0xFF00695F),
    secondary = Color(0xFF4A635F),
)

@Composable
fun HusecTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = if (isSystemInDarkTheme()) Dark else Light,
        content = content,
    )
}
