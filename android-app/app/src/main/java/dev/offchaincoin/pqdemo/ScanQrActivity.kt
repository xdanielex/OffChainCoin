package dev.offchaincoin.pqdemo

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.ImageFormat
import android.graphics.SurfaceTexture
import android.hardware.camera2.*
import android.media.ImageReader
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.util.Size
import android.view.Gravity
import android.view.Surface
import android.view.TextureView
import android.widget.Button
import android.widget.FrameLayout
import android.widget.TextView
import android.widget.Toast
import com.google.zxing.*
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.common.GlobalHistogramBinarizer
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Live QR scanner (Camera2 preview + ZXing decode on YUV frames).
 * Replaces the old ACTION_IMAGE_CAPTURE flow, which opened the camera
 * app to take a still photo instead of scanning. Returns the decoded
 * text in the "qr_text" extra with RESULT_OK.
 */
class ScanQrActivity : Activity() {
    private lateinit var texture: TextureView
    private var thread: HandlerThread? = null
    private var handler: Handler? = null
    private var camera: CameraDevice? = null
    private var session: CameraCaptureSession? = null
    private var reader: ImageReader? = null
    private val decoding = AtomicBoolean(false)
    private val finished = AtomicBoolean(false)
    private val zxReader = MultiFormatReader().apply {
        setHints(mapOf(
            DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
            DecodeHintType.TRY_HARDER to true))
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = FrameLayout(this).apply { setBackgroundColor(Color.BLACK) }
        texture = TextureView(this)
        root.addView(texture, FrameLayout.LayoutParams(-1, -1))
        root.addView(TextView(this).apply {
            text = "Point at the QR code"
            textSize = 20f; setTextColor(Color.WHITE); gravity = Gravity.CENTER
            typeface = resources.getFont(R.font.noto_sans_semibold)
            setBackgroundColor(Color.argb(140, 0, 0, 0)); setPadding(24, 24, 24, 24)
        }, FrameLayout.LayoutParams(-1, -2, Gravity.TOP))
        root.addView(Button(this).apply {
            text = "Cancel"; isAllCaps = false; textSize = 15f; isSingleLine = false; maxLines = 2
            typeface = resources.getFont(R.font.noto_sans_medium)
            setOnClickListener { finish() }
        }, FrameLayout.LayoutParams(-2, -2, Gravity.BOTTOM or Gravity.CENTER_HORIZONTAL).apply {
            bottomMargin = 48 })
        setContentView(root)

        if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(arrayOf(Manifest.permission.CAMERA), REQ_CAMERA_PERM)
        }
        texture.surfaceTextureListener = object : TextureView.SurfaceTextureListener {
            override fun onSurfaceTextureAvailable(s: SurfaceTexture, w: Int, h: Int) = openCamera()
            override fun onSurfaceTextureSizeChanged(s: SurfaceTexture, w: Int, h: Int) {}
            override fun onSurfaceTextureDestroyed(s: SurfaceTexture) = true
            override fun onSurfaceTextureUpdated(s: SurfaceTexture) {}
        }
    }

    override fun onRequestPermissionsResult(code: Int, perms: Array<out String>, res: IntArray) {
        super.onRequestPermissionsResult(code, perms, res)
        if (code == REQ_CAMERA_PERM) {
            if (res.firstOrNull() == PackageManager.PERMISSION_GRANTED) {
                if (texture.isAvailable) openCamera()
            } else {
                Toast.makeText(this,
                    "Camera permission denied: use Import QR from image",
                    Toast.LENGTH_LONG).show()
                finish()
            }
        }
    }

    private fun openCamera() {
        if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) return
        if (camera != null || finished.get()) return
        thread = HandlerThread("qr-scan").also { it.start() }
        handler = Handler(thread!!.looper)
        try {
            val manager = getSystemService(CameraManager::class.java)
            val id = manager.cameraIdList.firstOrNull { cid ->
                manager.getCameraCharacteristics(cid)
                    .get(CameraCharacteristics.LENS_FACING) == CameraCharacteristics.LENS_FACING_BACK
            } ?: manager.cameraIdList.firstOrNull() ?: run {
                Toast.makeText(this, "No camera available", Toast.LENGTH_LONG).show()
                finish(); return
            }
            val map = manager.getCameraCharacteristics(id)
                .get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP)
            val size = chooseSize(map?.getOutputSizes(ImageFormat.YUV_420_888))
            reader = ImageReader.newInstance(size.width, size.height, ImageFormat.YUV_420_888, 2)
            reader!!.setOnImageAvailableListener({ r -> onFrame(r) }, handler)
            texture.surfaceTexture?.setDefaultBufferSize(size.width, size.height)
            @Suppress("MissingPermission")
            manager.openCamera(id, object : CameraDevice.StateCallback() {
                override fun onOpened(device: CameraDevice) {
                    camera = device; startPreview(device)
                }
                override fun onDisconnected(device: CameraDevice) { device.close() }
                override fun onError(device: CameraDevice, error: Int) {
                    device.close()
                    runOnUiThread {
                        Toast.makeText(this@ScanQrActivity,
                            "Camera error ($error): use Import QR from image",
                            Toast.LENGTH_LONG).show(); finish()
                    }
                }
            }, handler)
        } catch (e: Exception) {
            Toast.makeText(this, "Camera not available: ${e.message}",
                Toast.LENGTH_LONG).show(); finish()
        }
    }

    private fun chooseSize(sizes: Array<Size>?): Size {
        if (sizes.isNullOrEmpty()) return Size(1280, 720)
        // Prefer 1280x720 (fast decode, enough resolution); else the
        // largest size not exceeding ~2 MP, else the smallest.
        sizes.firstOrNull { it.width == 1280 && it.height == 720 }?.let { return it }
        return sizes.filter { it.width.toLong() * it.height <= 2_100_000 }
            .maxByOrNull { it.width.toLong() * it.height }
            ?: sizes.minByOrNull { it.width.toLong() * it.height }!!
    }

    private fun startPreview(device: CameraDevice) {
        val previewSurface = Surface(texture.surfaceTexture)
        val readerSurface = reader!!.surface
        @Suppress("DEPRECATION")
        device.createCaptureSession(listOf(previewSurface, readerSurface),
            object : CameraCaptureSession.StateCallback() {
                override fun onConfigured(s: CameraCaptureSession) {
                    session = s
                    val req = device.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW).apply {
                        addTarget(previewSurface); addTarget(readerSurface)
                        set(CaptureRequest.CONTROL_AF_MODE,
                            CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE)
                        set(CaptureRequest.CONTROL_AE_MODE, CaptureRequest.CONTROL_AE_MODE_ON)
                    }
                    try { s.setRepeatingRequest(req.build(), null, handler) }
                    catch (e: Exception) { /* session closed */ }
                }
                override fun onConfigureFailed(s: CameraCaptureSession) {
                    runOnUiThread {
                        Toast.makeText(this@ScanQrActivity,
                            "Camera preview failed", Toast.LENGTH_LONG).show()
                        finish()
                    }
                }
            }, handler)
    }

    private fun onFrame(r: ImageReader) {
        val image = try { r.acquireLatestImage() } catch (e: Exception) { null } ?: return
        try {
            if (finished.get() || !decoding.compareAndSet(false, true)) return
            val plane = image.planes[0]
            val w = image.width; val h = image.height
            val rowStride = plane.rowStride; val pixelStride = plane.pixelStride
            val buf = plane.buffer
            val data = ByteArray(w * h)
            if (pixelStride == 1 && rowStride == w) {
                buf.get(data, 0, minOf(data.size, buf.remaining()))
            } else {
                val row = ByteArray(rowStride)
                for (y in 0 until h) {
                    buf.position(y * rowStride)
                    buf.get(row, 0, minOf(rowStride, buf.remaining()))
                    if (pixelStride == 1) System.arraycopy(row, 0, data, y * w, w)
                    else for (x in 0 until w) data[y * w + x] = row[x * pixelStride]
                }
            }
            val text = decode(data, w, h) ?: decode(rotate90(data, w, h), h, w)
            if (text != null && finished.compareAndSet(false, true)) {
                setResult(RESULT_OK, Intent().putExtra("qr_text", text))
                runOnUiThread { finish() }
            }
        } catch (e: Exception) {
            // Frame dropped; keep scanning.
        } finally {
            decoding.set(false)
            image.close()
        }
    }

    private fun decode(data: ByteArray, w: Int, h: Int): String? {
        // Hybrid first, global-histogram fallback (helps dense QRs and
        // uneven screen lighting), inverted as last resort.
        val src = PlanarYUVLuminanceSource(data, w, h, 0, 0, w, h, false)
        for (bmp in listOf(BinaryBitmap(HybridBinarizer(src)),
                           BinaryBitmap(GlobalHistogramBinarizer(src)))) {
            try { return zxReader.decodeWithState(bmp).text }
            catch (e: Exception) { /* try next */ } finally { zxReader.reset() }
        }
        return null
    }

    private fun rotate90(data: ByteArray, w: Int, h: Int): ByteArray {
        val out = ByteArray(data.size)
        for (y in 0 until h) for (x in 0 until w) out[x * h + (h - 1 - y)] = data[y * w + x]
        return out
    }

    override fun onPause() {
        super.onPause()
        try { session?.close() } catch (e: Exception) {}
        try { camera?.close() } catch (e: Exception) {}
        try { reader?.close() } catch (e: Exception) {}
        session = null; camera = null; reader = null
        thread?.quitSafely(); thread = null; handler = null
    }

    override fun onResume() {
        super.onResume()
        if (::texture.isInitialized && texture.isAvailable && !finished.get()) openCamera()
    }

    companion object { private const val REQ_CAMERA_PERM = 42 }
}
