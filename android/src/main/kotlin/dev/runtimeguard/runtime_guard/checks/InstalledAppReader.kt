package dev.runtimeguard.runtime_guard.checks

import android.content.Context
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.Drawable
import dev.runtimeguard.runtime_guard.InstalledAppMessage
import java.io.ByteArrayOutputStream

/** Reads what the system shows the end user for an other app: its name and its icon. */
internal object InstalledAppReader {
    /** Large enough for a list row or a dialog on a dense screen. */
    private const val ICON_SIZE_PIXELS = 192

    /** Null when the app is not installed or the system does not show it to this app. */
    fun read(context: Context, packageName: String): InstalledAppMessage? {
        val packages = context.packageManager
        val info = try {
            @Suppress("DEPRECATION")
            packages.getApplicationInfo(packageName, 0)
        } catch (_: PackageManager.NameNotFoundException) {
            return null
        }
        return InstalledAppMessage(
            packageName = packageName,
            label = packages.getApplicationLabel(info).toString(),
            // The name alone is still useful when the icon cannot be drawn.
            icon = runCatching { packages.getApplicationIcon(info).toPng() }.getOrNull(),
        )
    }

    private fun Drawable.toPng(): ByteArray {
        val bitmap = Bitmap.createBitmap(ICON_SIZE_PIXELS, ICON_SIZE_PIXELS, Bitmap.Config.ARGB_8888)
        setBounds(0, 0, ICON_SIZE_PIXELS, ICON_SIZE_PIXELS)
        draw(Canvas(bitmap))
        return ByteArrayOutputStream().use { stream ->
            bitmap.compress(Bitmap.CompressFormat.PNG, 100, stream)
            bitmap.recycle()
            stream.toByteArray()
        }
    }
}
