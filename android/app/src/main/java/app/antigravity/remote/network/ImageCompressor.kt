package app.antigravity.remote.network

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.ImageDecoder
import android.graphics.Matrix
import android.media.ExifInterface
import android.net.Uri
import android.os.Build
import android.provider.OpenableColumns
import android.system.Os
import android.system.OsConstants
import app.antigravity.remote.security.SecuritySanitizer
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.nio.ByteBuffer
import kotlin.math.max
import kotlin.math.roundToInt

data class CompressedImage(
    val bytes: ByteArray,
    val width: Int,
    val height: Int,
    val displayName: String,
    val sizeBytes: Int
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is CompressedImage) return false
        return width == other.width &&
            height == other.height &&
            displayName == other.displayName &&
            sizeBytes == other.sizeBytes &&
            bytes.contentEquals(other.bytes)
    }

    override fun hashCode(): Int {
        var result = bytes.contentHashCode()
        result = 31 * result + width
        result = 31 * result + height
        result = 31 * result + displayName.hashCode()
        result = 31 * result + sizeBytes
        return result
    }
}

/**
 * Downscales selected/shared screenshots to <= 1600px longest edge and compresses
 * to clean JPEG (stripping EXIF GPS/device metadata on re-encode).
 * Uses Android ImageDecoder (API 28+, ALLOCATOR_SOFTWARE) for native HEIC/AVIF/WebP/PNG/EXIF
 * single-pass decoding on Android 14/15 content:// URIs, with buffered BitmapFactory fallback.
 */
object ImageCompressor {

    const val MAX_EDGE_PX = 1600
    const val JPEG_QUALITY = 82
    const val MAX_UPLOAD_BYTES = 5 * 1024 * 1024
    private const val MAX_RAW_INPUT_BYTES = 32 * 1024 * 1024

    /**
     * Pure JVM-testable subsampling power-of-2 calculator for BitmapFactory.
     */
    fun computeInSampleSize(rawWidth: Int, rawHeight: Int, maxEdge: Int = MAX_EDGE_PX): Int {
        if (rawWidth <= 0 || rawHeight <= 0 || maxEdge <= 0) return 1
        var sampleSize = 1
        val limit = maxEdge * 2
        while (max(rawWidth / sampleSize, rawHeight / sampleSize) > limit) {
            sampleSize *= 2
        }
        return sampleSize
    }

    /**
     * Pure JVM-testable proportional downscale target size preserving aspect ratio.
     */
    fun computeTargetSize(width: Int, height: Int, maxEdge: Int = MAX_EDGE_PX): Pair<Int, Int> {
        if (width <= 0 || height <= 0) return 1 to 1
        val longest = max(width, height)
        if (longest <= maxEdge) return width to height
        val scale = maxEdge.toFloat() / longest.toFloat()
        val targetW = max(1, (width * scale).roundToInt())
        val targetH = max(1, (height * scale).roundToInt())
        return targetW to targetH
    }

    /**
     * Decodes a lightweight software thumbnail bitmap for Compose preview chips.
     */
    fun decodeThumbnailBitmap(jpegBytes: ByteArray, maxPx: Int = 128): Bitmap? = runCatching {
        if (jpegBytes.isEmpty()) return null
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(jpegBytes, 0, jpegBytes.size, bounds)
        if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return null
        val opts = BitmapFactory.Options().apply {
            inSampleSize = computeInSampleSize(bounds.outWidth, bounds.outHeight, maxPx)
            inPreferredConfig = Bitmap.Config.RGB_565
        }
        BitmapFactory.decodeByteArray(jpegBytes, 0, jpegBytes.size, opts)
    }.getOrNull()

    /**
     * Decodes a high-clarity software bitmap bounded by [maxPx] for fullscreen lightbox viewing.
     */
    fun decodeDisplayBitmap(imageBytes: ByteArray, maxPx: Int = MAX_EDGE_PX): Bitmap? = runCatching {
        if (imageBytes.isEmpty()) return null
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(imageBytes, 0, imageBytes.size, bounds)
        if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return null
        val opts = BitmapFactory.Options().apply {
            inSampleSize = computeInSampleSize(bounds.outWidth, bounds.outHeight, maxPx)
            inPreferredConfig = Bitmap.Config.ARGB_8888
        }
        BitmapFactory.decodeByteArray(imageBytes, 0, imageBytes.size, opts)
    }.getOrNull()

    fun compress(context: Context, uri: Uri, isRussian: Boolean = true): CompressedImage {
        // RT-P2-01: Fail closed on file://, own FileProvider, and malformed authorities for ALL callers
        if (!SecuritySanitizer.isSafeIncomingImageUri(
                scheme = uri.scheme,
                rawAuthority = uri.encodedAuthority ?: uri.authority,
                ownPackageName = context.packageName
            )
        ) {
            throw IOException(
                if (isRussian) "Недопустимый источник изображения" else "Unsupported image source"
            )
        }
        val displayName = resolveDisplayName(context, uri)
        val bitmap = decodeSoftwareScaledBitmap(context, uri, isRussian)
            ?: throw IOException(
                if (isRussian) {
                    "Не удалось открыть выбранное изображение (неподдерживаемый формат или нет доступа)"
                } else {
                    "Could not open the selected image (unsupported format or access denied)"
                }
            )

        val finalW: Int
        val finalH: Int
        var jpegBytes: ByteArray = ByteArray(0)
        try {
            finalW = bitmap.width
            finalH = bitmap.height
            require(finalW > 0 && finalH > 0) {
                if (isRussian) "Некорректный размер изображения" else "Invalid image dimensions"
            }
            // Step down JPEG quality gracefully if a noisy 1600px image exceeds 5 MiB
            for (quality in intArrayOf(JPEG_QUALITY, 70, 55)) {
                val out = ByteArrayOutputStream()
                // JPEG re-encoding produces a clean image stream with zero EXIF metadata
                val ok = bitmap.compress(Bitmap.CompressFormat.JPEG, quality, out)
                if (!ok) {
                    throw IOException(
                        if (isRussian) "Не удалось сжать изображение в JPEG" else "Could not compress image to JPEG"
                    )
                }
                val candidate = out.toByteArray()
                jpegBytes = candidate
                if (candidate.size <= MAX_UPLOAD_BYTES) break
            }
        } finally {
            bitmap.recycle()
        }

        require(jpegBytes.isNotEmpty()) {
            if (isRussian) "Пустое изображение после сжатия" else "Compressed image is empty"
        }
        require(jpegBytes.size <= MAX_UPLOAD_BYTES) {
            if (isRussian) "Изображение превышает лимит 5 МБ даже после сжатия"
            else "Image exceeds the 5 MB limit even after compression"
        }

        val normalizedName = displayName
            .substringBeforeLast('.', displayName)
            .replace(Regex("[^A-Za-z0-9._\\-а-яА-ЯёЁ ]"), "_")
            .trim()
            .take(40)
            .ifBlank { "screenshot" } + ".jpg"

        return CompressedImage(
            bytes = jpegBytes,
            width = finalW,
            height = finalH,
            displayName = normalizedName,
            sizeBytes = jpegBytes.size
        )
    }

    private fun decodeSoftwareScaledBitmap(context: Context, uri: Uri, isRussian: Boolean): Bitmap? {
        // Read once from an fstat-verified descriptor (blocks self-UID regular files & enforces 32 MiB cap, RT-P2-01)
        val rawBytes = readBoundedSafeBytes(context, uri, isRussian)

        // Primary path (Android 9–15 / API 28+): single-pass ImageDecoder over the verified ByteBuffer
        // Natively handles EXIF orientation, HEIC/HEIF, AVIF, WebP, PNG, and Photo Picker content:// URIs
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val decoded = runCatching {
                val source = ImageDecoder.createSource(ByteBuffer.wrap(rawBytes))
                ImageDecoder.decodeBitmap(source) { decoder, info, _ ->
                    decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
                    decoder.isMutableRequired = false
                    val (tw, th) = computeTargetSize(info.size.width, info.size.height, MAX_EDGE_PX)
                    if (tw > 0 && th > 0) {
                        decoder.setTargetSize(tw, th)
                    }
                }
            }.getOrNull()
            if (decoded != null) {
                return ensureSoftwareBitmap(decoded, isRussian)
            }
        }

        // Universal fallback (API 26-27 or OEM ImageDecoder quirks): decode from the same verified bytes
        val boundsOpts = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(rawBytes, 0, rawBytes.size, boundsOpts)
        val rawW = boundsOpts.outWidth
        val rawH = boundsOpts.outHeight
        require(rawW > 0 && rawH > 0) {
            if (isRussian) "Некорректный формат изображения" else "Invalid image format"
        }

        val rotationDegrees = readExifRotationFromBytes(rawBytes)
        val decodeOpts = BitmapFactory.Options().apply {
            inSampleSize = computeInSampleSize(rawW, rawH, MAX_EDGE_PX)
            inPreferredConfig = Bitmap.Config.ARGB_8888
        }
        val decoded = BitmapFactory.decodeByteArray(rawBytes, 0, rawBytes.size, decodeOpts)
            ?: throw IOException(
                if (isRussian) "Не удалось декодировать изображение" else "Could not decode image"
            )

        val oriented = applyRotation(ensureSoftwareBitmap(decoded, isRussian), rotationDegrees)
        val (targetW, targetH) = computeTargetSize(oriented.width, oriented.height, MAX_EDGE_PX)
        return if (targetW != oriented.width || targetH != oriented.height) {
            Bitmap.createScaledBitmap(oriented, targetW, targetH, true).also {
                if (it !== oriented) oriented.recycle()
            }
        } else {
            oriented
        }
    }

    private fun ensureSoftwareBitmap(bmp: Bitmap, isRussian: Boolean): Bitmap {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && bmp.config == Bitmap.Config.HARDWARE) {
            val copy = bmp.copy(Bitmap.Config.ARGB_8888, false)
            bmp.recycle()
            return copy ?: throw IOException(
                if (isRussian) "Не удалось преобразовать аппаратный Bitmap" else "Could not convert hardware bitmap"
            )
        }
        return bmp
    }

    private fun readBoundedSafeBytes(context: Context, uri: Uri, isRussian: Boolean): ByteArray {
        val afd = context.contentResolver.openAssetFileDescriptor(uri, "r")
            ?: throw IOException(
                if (isRussian) "Не удалось прочитать выбранное изображение" else "Could not read selected image"
            )
        return afd.use { descriptor ->
            // Defense-in-depth (RT-P2-01): reject regular files owned by our own Linux UID
            val st = runCatching { Os.fstat(descriptor.fileDescriptor) }.getOrNull()
            if (st != null && OsConstants.S_ISREG(st.st_mode)) {
                if (st.st_uid == Os.getuid()) {
                    throw IOException(
                        if (isRussian) "Недопустимый источник изображения" else "Unsupported image source"
                    )
                }
                if (st.st_size > MAX_RAW_INPUT_BYTES.toLong()) {
                    throw IOException(
                        if (isRussian) "Исходный файл изображения слишком большой (> 32 МБ)"
                        else "Source image file is too large (> 32 MB)"
                    )
                }
            }
            descriptor.createInputStream().use { input ->
                val out = ByteArrayOutputStream()
                val buf = ByteArray(16_384)
                var total = 0
                while (true) {
                    val n = input.read(buf)
                    if (n <= 0) break
                    total += n
                    if (total > MAX_RAW_INPUT_BYTES) {
                        throw IOException(
                            if (isRussian) "Исходный файл изображения слишком большой (> 32 МБ)"
                            else "Source image file is too large (> 32 MB)"
                        )
                    }
                    out.write(buf, 0, n)
                }
                out.toByteArray()
            }
        }
    }

    private fun readExifRotationFromBytes(rawBytes: ByteArray): Float = runCatching {
        ByteArrayInputStream(rawBytes).use { input ->
            val exif = ExifInterface(input)
            when (exif.getAttributeInt(ExifInterface.TAG_ORIENTATION, ExifInterface.ORIENTATION_NORMAL)) {
                ExifInterface.ORIENTATION_ROTATE_90 -> 90f
                ExifInterface.ORIENTATION_ROTATE_180 -> 180f
                ExifInterface.ORIENTATION_ROTATE_270 -> 270f
                else -> 0f
            }
        }
    }.getOrDefault(0f)

    private fun applyRotation(bitmap: Bitmap, degrees: Float): Bitmap {
        if (degrees == 0f) return bitmap
        val matrix = Matrix().apply { postRotate(degrees) }
        val rotated = Bitmap.createBitmap(bitmap, 0, 0, bitmap.width, bitmap.height, matrix, true)
        if (rotated !== bitmap) bitmap.recycle()
        return rotated
    }

    private fun resolveDisplayName(context: Context, uri: Uri): String = runCatching {
        context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) {
                val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (idx >= 0) cursor.getString(idx) else null
            } else {
                null
            }
        }
    }.getOrNull()?.takeIf { it.isNotBlank() } ?: "screenshot.jpg"
}
