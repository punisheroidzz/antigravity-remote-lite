package app.antigravity.remote

import app.antigravity.remote.network.ImageCompressor
import org.junit.Assert.assertEquals
import org.junit.Test

class ImageCompressorMathTest {

    @Test
    fun computeInSampleSizeScalesByPowersOfTwo() {
        assertEquals(1, ImageCompressor.computeInSampleSize(1080, 2400))
        assertEquals(1, ImageCompressor.computeInSampleSize(3200, 1800))
        assertEquals(2, ImageCompressor.computeInSampleSize(6400, 3600))
        assertEquals(4, ImageCompressor.computeInSampleSize(12800, 7200))
        assertEquals(1, ImageCompressor.computeInSampleSize(0, 0))
    }

    @Test
    fun computeTargetSizeCapsLongestEdgeAt1600PreservingAspectRatio() {
        assertEquals(1200 to 800, ImageCompressor.computeTargetSize(1200, 800))
        assertEquals(1600 to 800, ImageCompressor.computeTargetSize(3200, 1600))
        assertEquals(720 to 1600, ImageCompressor.computeTargetSize(1080, 2400))
        assertEquals(1600 to 1600, ImageCompressor.computeTargetSize(4096, 4096))
    }
}
