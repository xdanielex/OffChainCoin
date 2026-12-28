package dev.offchaincoin.pqdemo

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Color
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.MediaStore
import android.text.InputType
import android.text.SpannableString
import android.text.Spanned
import android.text.style.RelativeSizeSpan
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.*
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.MultiFormatReader
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.EncodeHintType
import com.google.zxing.DecodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import android.util.Base64
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.FileOutputStream
import java.util.UUID
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import kotlin.concurrent.thread

/**
 * OffChainCoin PQ — functional parity with previous app (see PARITY.md).
 * UI modelled on activity_main.xml: toolbar+menu, balance card, pending
 * card, Quick Actions Send/Receive, grid Export Coin/Import Coin/
 * Export QR/Import QR. No log view: status messages only.
 * Loop KEM not audited; demo coins, no server issuance.
 */
class MainActivity : Activity() {
    private lateinit var identity: Protocol.Identity
    private lateinit var wallet: Wallet
    private lateinit var statusView: TextView
    private lateinit var balanceView: TextView
    private lateinit var pendingView: TextView
    private lateinit var content: LinearLayout
    private lateinit var progressBar: ProgressBar
    private lateinit var progressLabel: TextView
    @Volatile private var criticalOperation = false
    @Volatile private var busy = false
    @Volatile private var ready = false
    private var bonded: List<BluetoothDevice> = emptyList()
    private var discovered: List<BluetoothDevice> = emptyList()
    private var sendDevices: List<BluetoothDevice> = emptyList()
    private var pendingPairAddress: String? = null
    private var pendingPairCount: Int = 0
    private var sendRefresh: (() -> Unit)? = null
    private var btReceiverRegistered = false
    private val prefs by lazy { getSharedPreferences("pqdemo", MODE_PRIVATE) }
    private val paymentKey by lazy { PaymentKey(this) }
    private val contacts by lazy { Contacts(this) }
    @Volatile private var pinKey: ByteArray? = null

    private val primary = Color.parseColor("#6750A4")
    private val primaryContainer = Color.parseColor("#EADDFF")
    private val onPrimaryContainer = Color.parseColor("#21005D")
    private val bg = Color.parseColor("#FFFBFE")
    private val onSurface = Color.parseColor("#1C1B1F")
    private val secondary = Color.parseColor("#625B71")
    private fun dp(v: Int) = (v * resources.displayMetrics.density).toInt()
    private fun card(fill: Int, stroke: Int? = null) = GradientDrawable().apply {
        cornerRadius = dp(12).toFloat(); setColor(fill)
        if (stroke != null) setStroke(dp(1), stroke)
    }
    // Bundled Noto Sans (res/font, OFL): device fonts on Daniele's
    // Oukitel closed/clipped the 'y' descender so "Payment" read as
    // "Pavment" even at medium weight. Bundling makes rendering
    // identical on every phone; grid labels also avoid 'y' entirely
    // (Export Coin / Import Coin).
    private val uiTypeface: Typeface by lazy { resources.getFont(R.font.noto_sans_medium) }
    private val uiTypefaceBold: Typeface by lazy { resources.getFont(R.font.noto_sans_semibold) }
    private fun label(text: String, size: Float = 15f, color: Int = onSurface, bold: Boolean = false) =
        TextView(this).apply {
            this.text = text; textSize = size; setTextColor(color)
            typeface = if (bold) uiTypefaceBold else uiTypeface
            isSingleLine = false; ellipsize = null; includeFontPadding = true
        }
    private fun btn(text: String, filled: Boolean = true, onClick: () -> Unit) = Button(this).apply {
        // v18: Android Button defaults to singleLine, which clipped the
        // second line of "Seal to <name>\n<fingerprint>" and long labels
        // like "Use password instead..." on Daniele's phone. Smaller
        // text, explicit multi-line wrap, no ellipsising, flexible height.
        this.text = text; isAllCaps = false; textSize = 15f; typeface = uiTypeface
        isSingleLine = false; maxLines = 4; ellipsize = null
        gravity = Gravity.CENTER; minHeight = dp(52)
        letterSpacing = 0.01f; setLineSpacing(0f, 1.12f); includeFontPadding = true
        if (filled) { setTextColor(Color.WHITE); background = GradientDrawable().apply {
            cornerRadius = dp(20).toFloat(); setColor(primary) } }
        else { setTextColor(primary); background = GradientDrawable().apply {
            cornerRadius = dp(20).toFloat(); setColor(Color.WHITE); setStroke(dp(1), primary) } }
        setPadding(dp(12), dp(10), dp(12), dp(10)); setOnClickListener { onClick() }
    }
    private fun input(hint: String, numeric: Boolean = false, password: Boolean = false) =
        EditText(this).apply {
            this.hint = hint; textSize = 17f; setTextColor(onSurface); typeface = uiTypeface
            background = card(Color.WHITE, primary); setPadding(dp(16), dp(12), dp(16), dp(12))
            inputType = when {
                password -> InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
                numeric -> InputType.TYPE_CLASS_NUMBER
                else -> InputType.TYPE_CLASS_TEXT
            }
            layoutParams = LinearLayout.LayoutParams(-1, dp(56)).apply {
                topMargin = dp(4); bottomMargin = dp(12) }
        }
    // v26 (Daniele): only the last message, never accumulate. One
    // status line per screen, replaced on every update; no Toast
    // queue piling messages up either.
    private fun status(msg: String) = runOnUiThread {
        if (::statusView.isInitialized) statusView.text = msg
    }
    private fun refreshCounts() = runOnUiThread {
        if (::balanceView.isInitialized) balanceView.text = "${wallet.spendable}"
        if (::pendingView.isInitialized) pendingView.text = "${wallet.pending.size}"
    }

    private fun setActionsEnabled(view: View, enabled: Boolean) {
        view.isEnabled = enabled
        if (view is ViewGroup) for (i in 0 until view.childCount)
            setActionsEnabled(view.getChildAt(i), enabled)
    }
    /** English progress with percent/count. During critical writes
     *  actions and Back are disabled; safe exit is picker cancel or
     *  reclaim after interruption, never killing mid-write. */
    private fun showProgress(percent: Int, text: String, critical: Boolean = true) {
        runOnUiThread {
            criticalOperation = critical
            if (::progressBar.isInitialized) {
                progressBar.visibility = View.VISIBLE
                progressBar.progress = percent.coerceIn(0, 100)
                progressLabel.visibility = View.VISIBLE
                progressLabel.text = "${percent.coerceIn(0, 100)}% — $text"
            }
            if (::content.isInitialized) setActionsEnabled(content, !critical)
            status(text)
        }
    }
    private fun clearProgress(text: String? = null) {
        runOnUiThread {
            criticalOperation = false
            if (::progressBar.isInitialized) {
                progressBar.visibility = View.GONE; progressBar.progress = 0
                progressLabel.visibility = View.GONE; progressLabel.text = ""
            }
            if (::content.isInitialized) setActionsEnabled(content, true)
            if (text != null) status(text)
        }
    }
    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        if (criticalOperation) {
            status("Please wait: critical operation in progress. Do not close the app.")
            return
        }
        super.onBackPressed()
    }
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // v6 fix (Oukitel splash hang): draw first frame IMMEDIATELY.
        // Identity/wallet load used to run synchronously before
        // setContentView, so any stall/exception there left the system
        // splash (robot logo, no app theme/icon) on screen forever.
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL; setBackgroundColor(bg) }
        // Toolbar + menu (original menu_main.xml)
        root.addView(LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
            setBackgroundColor(primary); setPadding(dp(20), dp(14), dp(12), dp(14))
            addView(label("OffChainCoin", 22f, Color.WHITE, true).apply {
                layoutParams = LinearLayout.LayoutParams(0, -2, 1f) })
            addView(Button(this@MainActivity).apply {
                text = "⋮"; textSize = 22f; setTextColor(Color.WHITE)
                setBackgroundColor(Color.TRANSPARENT)
                setOnClickListener { showMenu(it) }
            })
        })
        progressLabel = label("", 14f, primary, true).apply {
            visibility = View.GONE; setPadding(dp(16), dp(8), dp(16), 0) }
        progressBar = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
            max = 100; progress = 0; visibility = View.GONE
            layoutParams = LinearLayout.LayoutParams(-1, dp(10)).apply {
                setMargins(dp(16), dp(4), dp(16), dp(8)) } }
        root.addView(progressLabel); root.addView(progressBar)
        content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL; setPadding(dp(16), dp(12), dp(16), dp(16)) }
        root.addView(ScrollView(this).apply { isFillViewport = true; addView(content) })
        setContentView(root)
        content.addView(label("OffChainCoin", 22f, onSurface, true))
        content.addView(label("Loading wallet\u2026", 15f, secondary))
        thread {
            try {
                identity = loadOrCreateIdentity()
                wallet = Wallet(this@MainActivity)
                wallet.load()
                if (wallet.integrityOk) { wallet.ensureOutgoingMetadata(); wallet.observeClock() }
                // v20 clean wallet (Daniele, 2026-12-19): before node 0
                // issues real test coins, remove every demo coin once,
                // so demo and node coins can never mix. Identity, PIN,
                // payment key and contacts are preserved.
                if (wallet.integrityOk &&
                    !prefs.getBoolean("clean_wallet_v20", false)) {
                    wallet.resetToEmpty()
                    // commit(), not apply(): the flag is part of the
                    // anchored state, so it must be durable before
                    // the anchor advances over it.
                    prefs.edit().putBoolean("clean_wallet_v20", true)
                        .remove("balance").commit()
                    wallet.save()
                }
                ready = true
                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    if (prefs.getString("pin_hash", null) == null) showPinSetup() else showPinUnlock()
                }
            } catch (e: Exception) {
                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    content.removeAllViews()
                    content.addView(label("Startup error", 20f, Color.RED, true))
                    content.addView(label(e.message ?: e.javaClass.simpleName, 15f, secondary))
                    content.addView(btn("Retry") { recreate() })
                }
            }
        }
    }

    private fun showMenu(anchor: View) {
        PopupMenu(this, anchor).apply {
            menu.add("My Payment Key"); menu.add("Trusted contacts")
            menu.add("Verify coins")
            menu.add("Bootstrap server settings"); menu.add("Attestation check")
            menu.add("Version 2.27 PQ").isEnabled = false
            setOnMenuItemClickListener {
                if (!ready) { status("Loading\u2026"); return@setOnMenuItemClickListener true }
                if (!wallet.integrityOk && it.title != "Attestation check") {
                    status("Operations blocked: wallet state anchor check failed")
                    return@setOnMenuItemClickListener true
                }
                when (it.title) {
                    "My Payment Key" -> showPaymentKey()
                    "Trusted contacts" -> showContacts()
                    "Verify coins" -> verifyCoins()
                    "Bootstrap server settings" -> showBootstrap()
                    "Attestation check" -> showAttestation()
                }; true
            }; show()
        }
    }

    // ---------- PIN ----------
    /** Key encrypting the payment private key at rest, from the PIN. */
    private fun derivePinKey(pin: String): ByteArray {
        var saltHex = prefs.getString("paykey_salt", null)
        if (saltHex == null) {
            val salt = ByteArray(16).also { Crypto.random.nextBytes(it) }
            saltHex = salt.joinToString("") { "%02x".format(it) }
            prefs.edit().putString("paykey_salt", saltHex).commit()
        }
        val salt = saltHex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512")
            .generateSecret(PBEKeySpec(pin.toCharArray(), salt, 120_000, 256)).encoded
    }
    private fun ensurePaymentKey() {
        val k = pinKey ?: return
        try {
            paymentKey.loadOrCreate(k)
            // Payment-key file and PIN salt are part of the anchored
            // state: advance the hardware anchor over them (no-op
            // rotation when nothing changed).
            if (wallet.integrityOk) wallet.save()
        } catch (e: Exception) {
            status("Payment key error: ${e.message}") }
    }
    private fun pinHash(pin: String, salt: ByteArray): String =
        SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512")
            .generateSecret(PBEKeySpec(pin.toCharArray(), salt, 120_000, 256)).encoded
            .joinToString("") { "%02x".format(it) }
    private fun showPinSetup() {
        content.removeAllViews()
        content.addView(label("Welcome to OffChainCoin", 22f, onSurface, true))
        content.addView(label("Set up a PIN to secure your wallet.", 15f, secondary))
        val pin = input("PIN", numeric = true, password = true); content.addView(pin)
        content.addView(btn("Continue") {
            val p = pin.text.toString()
            if (p.length < 4) { status("PIN too short"); return@btn }
            status("Setting PIN\u2026")
            thread {
                val salt = ByteArray(16).also { Crypto.random.nextBytes(it) }
                val hash = pinHash(p, salt)
                prefs.edit().putString("pin_salt", salt.joinToString("") { "%02x".format(it) })
                    .putString("pin_hash", hash).commit()
                pinKey = derivePinKey(p); ensurePaymentKey()
                runOnUiThread { if (!isFinishing && !isDestroyed) showMain() }
            }
        })
    }
    private fun showPinUnlock() {
        content.removeAllViews()
        content.addView(label("OffChainCoin", 22f, onSurface, true))
        content.addView(label("Enter your PIN to unlock", 15f, secondary))
        val pin = input("PIN", numeric = true, password = true); content.addView(pin)
        content.addView(btn("Unlock") {
            val entered = pin.text.toString()
            status("Checking PIN\u2026")
            thread {
                val ok = try {
                    val salt = prefs.getString("pin_salt", "")!!.chunked(2)
                        .map { it.toInt(16).toByte() }.toByteArray()
                    (pinHash(entered, salt) == prefs.getString("pin_hash", "")).also { ok ->
                        if (ok) { pinKey = derivePinKey(entered); ensurePaymentKey() } }
                } catch (e: Exception) { false }
                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    if (ok) showMain() else status("Incorrect PIN")
                }
            }
        })
    }

    // ---------- Main ----------
    private fun showMain() {
        sendRefresh = null; pendingPairAddress = null
        content.removeAllViews()
        if (!wallet.integrityOk) {
            content.addView(label("Storage integrity compromised", 18f, Color.RED, true))
            content.addView(label("Operations blocked: " + wallet.integrityError +
                ". No coins were deleted. Do not uninstall and do not clear app data: " +
                "restore the correct wallet state on this phone, or recover through " +
                "the payment-key backup / governance recovery path. Contact support " +
                "if this was not a restore attempt.", 15f, secondary))
            return
        }
        content.addView(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL; background = card(Color.WHITE, primaryContainer)
            elevation = dp(4).toFloat(); setPadding(dp(20), dp(16), dp(20), dp(16))
            layoutParams = LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(16) }
            addView(label("Your Balance", 15f, secondary))
            balanceView = label("${wallet.spendable}", 48f, primary, true); addView(balanceView)
            addView(label("Available Coins", 14f, secondary))
        })
        content.addView(LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
            background = card(primaryContainer); setPadding(dp(16), dp(12), dp(16), dp(12))
            layoutParams = LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(24) }
            addView(LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.VERTICAL
                layoutParams = LinearLayout.LayoutParams(0, -2, 1f)
                addView(label("Pending Verification", 14f, onSurface))
                pendingView = label("${wallet.pending.size}", 28f, secondary, true); addView(pendingView)
            })
            addView(btn("Verify") { verifyCoins() })
        })
        content.addView(label("Quick Actions", 17f, onSurface, true).apply {
            layoutParams = LinearLayout.LayoutParams(-2, -2).apply { bottomMargin = dp(12) } })
        content.addView(LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(12) }
            // Bluetooth symbol left of the word, white on purple pill,
            // icon+text centred as a group (Daniele's request).
            fun btBtn(text: String, onClick: () -> Unit) = btn(text, true, onClick).apply {
                setCompoundDrawablesWithIntrinsicBounds(R.drawable.ic_bluetooth, 0, 0, 0)
                compoundDrawablePadding = dp(8)
                gravity = Gravity.CENTER
            }
            addView(btBtn("Send") { showSend() }.apply {
                layoutParams = LinearLayout.LayoutParams(0, dp(56), 1f).apply { marginEnd = dp(6) } })
            addView(btBtn("Receive") { showReceive() }.apply {
                layoutParams = LinearLayout.LayoutParams(0, dp(56), 1f).apply { marginStart = dp(6) } })
        })
        // Secondary grid 2x2 as original
        val grid = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL; background = card(Color.WHITE, primaryContainer)
            setPadding(dp(12), dp(12), dp(12), dp(12)) }
        // Grid buttons: bundled SemiBold 18sp, tall enough that no
        // descender can clip; labels have no 'y' (Export/Import Coin).
        fun gridBtn(text: String, onClick: () -> Unit) = btn(text, false, onClick).apply {
            typeface = uiTypefaceBold
            textSize = 16f; letterSpacing = 0.02f; setLineSpacing(dp(1).toFloat(), 1.12f)
            gravity = Gravity.CENTER; includeFontPadding = true
            setPadding(dp(8), dp(8), dp(8), dp(8))
            minHeight = dp(72)
            layoutParams = LinearLayout.LayoutParams(0, -2, 1f)
                .apply { setMargins(dp(4), dp(4), dp(4), dp(4)) }
        }
        fun row(a: Pair<String, () -> Unit>, b: Pair<String, () -> Unit>) =
            LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                addView(gridBtn(a.first) { a.second() })
                addView(gridBtn(b.first) { b.second() })
            }
        grid.addView(row("Export\nCoin" to { showExportDisk() }, "Import\nCoin" to { showImport() }))
        grid.addView(row("Export\nQR Code" to { showExportQr() }, "Import\nQR Code" to { showImportQr() }))
        content.addView(grid)
        content.addView(btn("My Payment Key", false) { showPaymentKey() }.apply {
            layoutParams = LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(12) } })
        // v26 (Daniele): no reserved-state messages pile up on the
        // home screen. Each warning lives in its own screen instead:
        // Export QR Code (qrOut), Export Coin (fileOut), Send
        // (reservedIds retry). Home keeps only the single last-action
        // status line below, which replaces itself, never accumulates.
        statusView = label("", 14f, secondary).apply {
            gravity = Gravity.CENTER
            layoutParams = LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(20) } }
        content.addView(statusView)
        ensurePermissions()
    }
    private fun backBtn() = btn("← Back", false) { showMain() }.apply {
        layoutParams = LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(16) } }
    private fun screenTitle(t: String) = label(t, 20f, onSurface, true).apply {
        layoutParams = LinearLayout.LayoutParams(-2, -2).apply { bottomMargin = dp(12) } }

    // ---------- Bluetooth Send / Receive ----------
    private fun adapter(): BluetoothAdapter? =
        (getSystemService(BLUETOOTH_SERVICE) as BluetoothManager).adapter
    private fun btPermissions(): Array<String> =
        if (Build.VERSION.SDK_INT >= 31)
            arrayOf(Manifest.permission.BLUETOOTH_CONNECT, Manifest.permission.BLUETOOTH_SCAN)
        else
            arrayOf(Manifest.permission.ACCESS_FINE_LOCATION)
    private fun ensurePermissions(): Boolean {
        val need = btPermissions()
            .filter { checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED }
        if (need.isNotEmpty()) requestPermissions(need.toTypedArray(), 1)
        return need.isEmpty()
    }
    private fun requestDiscoverable() {
        try {
            val a = adapter() ?: return
            if (!a.isEnabled) {
                startActivity(Intent(BluetoothAdapter.ACTION_REQUEST_ENABLE)); return
            }
            if (a.scanMode != BluetoothAdapter.SCAN_MODE_CONNECTABLE_DISCOVERABLE) {
                val i = Intent(BluetoothAdapter.ACTION_REQUEST_DISCOVERABLE)
                i.putExtra(BluetoothAdapter.EXTRA_DISCOVERABLE_DURATION, 300)
                startActivity(i)
                status("Tap Allow so the sender can find this phone (visible 5 minutes).")
            } else status("This phone is visible to the sender.")
        } catch (e: SecurityException) { status("Bluetooth permission missing"); ensurePermissions() }
    }
    private fun deviceLabel(d: BluetoothDevice): String {
        val name = try { d.name ?: "Unknown device" } catch (e: SecurityException) { "Unknown device" }
        return try {
            when (d.bondState) {
                BluetoothDevice.BOND_BONDED -> "\uD83D\uDD17 $name (${d.address})"
                BluetoothDevice.BOND_BONDING -> "\u25D0 $name (${d.address}) - pairing..."
                else -> "\u25CB $name (${d.address}) - tap to pair"
            }
        } catch (e: SecurityException) { d.address }
    }
    private fun ensureBtReceiver() {
        if (btReceiverRegistered) return
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(c: Context, i: Intent) {
                when (i.action) {
                    BluetoothDevice.ACTION_FOUND -> {
                        @Suppress("DEPRECATION")
                        val d = i.getParcelableExtra<BluetoothDevice>(BluetoothDevice.EXTRA_DEVICE)
                        if (d != null && discovered.none { it.address == d.address }) {
                            discovered = discovered + d; sendRefresh?.invoke()
                        }
                    }
                    BluetoothAdapter.ACTION_DISCOVERY_FINISHED -> {
                        status("Scan finished. \uD83D\uDD17 = paired. Tap an unpaired device to pair it.")
                        sendRefresh?.invoke()
                    }
                    BluetoothDevice.ACTION_BOND_STATE_CHANGED -> {
                        @Suppress("DEPRECATION")
                        val d = i.getParcelableExtra<BluetoothDevice>(BluetoothDevice.EXTRA_DEVICE)
                        val state = i.getIntExtra(BluetoothDevice.EXTRA_BOND_STATE, BluetoothDevice.ERROR)
                        sendRefresh?.invoke()
                        if (d != null && d.address == pendingPairAddress) {
                            when (state) {
                                BluetoothDevice.BOND_BONDED -> {
                                    val n = pendingPairCount
                                    pendingPairAddress = null
                                    status("Paired. Connecting to send $n coins...")
                                    if (n > 0) startSender(d, n)
                                }
                                BluetoothDevice.BOND_NONE -> {
                                    pendingPairAddress = null
                                    status("Pairing cancelled or failed. Tap the device to try again.")
                                }
                            }
                        }
                    }
                }
            }
        }
        val filter = IntentFilter().apply {
            addAction(BluetoothDevice.ACTION_FOUND)
            addAction(BluetoothAdapter.ACTION_DISCOVERY_FINISHED)
            addAction(BluetoothDevice.ACTION_BOND_STATE_CHANGED)
        }
        registerReceiver(receiver, filter); btReceiverRegistered = true
    }
    private fun showSend() {
        ensureBtReceiver()
        content.removeAllViews(); content.addView(screenTitle("Send"))
        content.addView(label("\uD83D\uDD17 paired device: tap to send. Unpaired: tap to pair first. " +
            "Other phone: open Receive and allow visibility, then Scan here.", 15f, secondary))
        // v26: the pending-transfer warning moved here from the home
        // screen; the count is prefilled with the reserved batch so a
        // retry to the same receiver is one tap on the device.
        if (wallet.reservedIds.isNotEmpty())
            content.addView(label("Pending Bluetooth transfer: " +
                "${wallet.reservedIds.size} reserved coins. Tap the same " +
                "receiver to retry.", 15f, Color.RED, true).apply {
                layoutParams = LinearLayout.LayoutParams(-1, -2)
                    .apply { topMargin = dp(8); bottomMargin = dp(8) } })
        val count = input("Number of coins to send", numeric = true).apply {
            setText(if (wallet.reservedIds.isNotEmpty())
                "${wallet.reservedIds.size}" else "10") }
        val list = ListView(this).apply {
            layoutParams = LinearLayout.LayoutParams(-1, dp(260)) }
        fun refresh() {
            try {
                bonded = adapter()?.bondedDevices?.toList() ?: emptyList()
                val byAddress = LinkedHashMap<String, BluetoothDevice>()
                bonded.forEach { byAddress[it.address] = it }
                discovered.forEach { if (!byAddress.containsKey(it.address)) byAddress[it.address] = it }
                sendDevices = byAddress.values.toList()
                list.adapter = ArrayAdapter(this, android.R.layout.simple_list_item_1,
                    sendDevices.map { deviceLabel(it) })
            } catch (e: SecurityException) { status("Bluetooth permission missing"); ensurePermissions() }
        }
        sendRefresh = { runOnUiThread { refresh() } }
        list.setOnItemClickListener { _, _, pos, _ ->
            val n = count.text.toString().toIntOrNull() ?: 0
            if (n <= 0) { status("Invalid coin count"); return@setOnItemClickListener }
            val device = sendDevices.getOrNull(pos) ?: return@setOnItemClickListener
            try {
                when (device.bondState) {
                    BluetoothDevice.BOND_BONDED -> startSender(device, n)
                    BluetoothDevice.BOND_BONDING -> status("Pairing in progress: confirm on both phones.")
                    else -> {
                        adapter()?.cancelDiscovery()
                        pendingPairAddress = device.address; pendingPairCount = n
                        status("Pairing... confirm on both phones.")
                        if (!device.createBond()) {
                            pendingPairAddress = null
                            status("Pairing could not start. Keep both phones nearby and try again.")
                        }
                        refresh()
                    }
                }
            } catch (e: SecurityException) {
                pendingPairAddress = null; status("Bluetooth permission missing"); ensurePermissions()
            }
        }
        content.addView(list); content.addView(count)
        content.addView(btn("Scan for Devices", false) { startDiscovery() })
        statusView = label("", 14f, secondary); content.addView(statusView)
        content.addView(backBtn()); refresh()
    }
    private fun startDiscovery() {
        ensureBtReceiver()
        if (!ensurePermissions()) {
            status("Allow the Bluetooth permission, then tap Scan for Devices again."); return
        }
        try {
            val a = adapter()
            if (a == null) { status("Bluetooth not available on this phone."); return }
            if (!a.isEnabled) {
                startActivity(Intent(BluetoothAdapter.ACTION_REQUEST_ENABLE))
                status("Turn Bluetooth on, then tap Scan for Devices again."); return
            }
            a.cancelDiscovery(); discovered = emptyList(); sendRefresh?.invoke()
            if (a.startDiscovery())
                status("Searching... On the other phone open Receive and allow visibility. " +
                    "\uD83D\uDD17 = paired, tap an unpaired device to pair it.")
            else
                status("Scan could not start. Wait a few seconds and tap Scan again.")
        } catch (e: SecurityException) { status("Scan permission missing"); ensurePermissions() }
    }
    private fun startSender(device: BluetoothDevice, count: Int) {
        if (!signerAnchorOk()) {
            status("Unofficial app signature: install the official release"); return }
        if (busy) { status("Operation already in progress"); return }
        // Reservation durable before payload; retry reuses same batch/transfer.
        val coins: List<Coin>
        if (wallet.reservedIds.isNotEmpty()) {
            coins = wallet.valid.filter { it.id in wallet.reservedIds }
            if (coins.size != count) { status("Retry: send the ${coins.size} reserved coins"); return }
        } else {
            if (count > wallet.spendable) { status("Insufficient balance: ${wallet.spendable}"); return }
            coins = wallet.takeSpendable(count)
            wallet.reservedIds = coins.map { it.id }.toMutableSet()
            wallet.transferId = UUID.randomUUID().toString()
            wallet.mayHaveReachedPeer = false; wallet.recipientFp = ""; wallet.save()
        }
        busy = true
        thread {
            var socket: android.bluetooth.BluetoothSocket? = null
            try {
                if (device.bondState != BluetoothDevice.BOND_BONDED)
                    throw Exception("Device not bonded: pair it first via Bluetooth")
                status("Connecting…")
                socket = device.createRfcommSocketToServiceRecord(Protocol.SERVICE_UUID)
                adapter()?.cancelDiscovery(); socket.connect()
                if (socket.remoteDevice.bondState != BluetoothDevice.BOND_BONDED)
                    throw Exception("Bond not verified")
                val sent = Protocol.runSender(DataInputStream(socket.inputStream),
                    DataOutputStream(socket.outputStream), identity, wallet, coins, ownSignerDigest()) { status(it) }
                status("Sent $sent coins")
                runOnUiThread { showMain() }
            } catch (e: Exception) {
                if (!wallet.mayHaveReachedPeer) {
                    wallet.reservedIds.clear(); wallet.transferId = ""; wallet.save()
                    status("Send failed: ${e.message}. Coins released.")
                } else status("Send uncertain: ${e.message}. Coins reserved: retry to the same receiver.")
                runOnUiThread { showMain() }
            } finally { try { socket?.close() } catch (_: Exception) {}; busy = false }
        }
    }
    private fun showReceive() {
        if (!signerAnchorOk()) {
            status("Unofficial app signature: install the official release"); return }
        content.removeAllViews(); content.addView(screenTitle("Receive"))
        content.addView(label("Waiting for sender...", 17f, onSurface, true))
        content.addView(label("Make sure the sender is nearby and sending coins", 15f, secondary))
        content.addView(label("If this phone is not paired yet, allow visibility " +
            "so the sender's Scan can find it.", 15f, secondary))
        content.addView(btn("Make Discoverable (5 min)", false) { requestDiscoverable() })
        statusView = label("Listening on Bluetooth...", 15f, secondary); content.addView(statusView)
        content.addView(backBtn())
        ensurePermissions(); requestDiscoverable()
        if (busy) return
        busy = true
        thread {
            var server: android.bluetooth.BluetoothServerSocket? = null
            var socket: android.bluetooth.BluetoothSocket? = null
            try {
                server = adapter()?.listenUsingRfcommWithServiceRecord(
                    Protocol.SERVICE_NAME, Protocol.SERVICE_UUID)
                    ?: throw Exception("Bluetooth not available")
                socket = server.accept(120_000)
                if (socket.remoteDevice.bondState != BluetoothDevice.BOND_BONDED)
                    throw Exception("Device not bonded")
                val n = Protocol.runReceiver(DataInputStream(socket.inputStream),
                    DataOutputStream(socket.outputStream), identity, wallet, ownSignerDigest()) { status(it) }
                status(if (n > 0) "Received $n coins" else "Transfer already received (no duplicate)")
                runOnUiThread { showMain() }
            } catch (e: Exception) {
                status("Receive failed: ${e.message}")
                runOnUiThread { showMain() }
            } finally {
                try { socket?.close() } catch (_: Exception) {}
                try { server?.close() } catch (_: Exception) {}; busy = false
            }
        }
    }

    // ---------- Export Coin / Import Coin / Share ----------
    // v22: coins are reserved durably (wallet.fileOut) BEFORE the SAF
    // picker opens, exactly like v21 QR. There is no moment where a
    // coin file can exist while the coins are still spendable here.
    // Cancelling the picker before any write returns the coins (the
    // payload only existed in memory); once the file write succeeds
    // the batch is confirmed gone immediately, before the optional
    // password-file step, and cancelling that step never returns them.
    private var pendingExport: Pair<ByteArray, String>? = null // encrypted, password
    private var pendingSealedExport: ByteArray? = null // KEM-sealed, no password
    private var pendingExportBatch: String? = null // wallet.fileOut batch
    private var pendingExportFileWritten = false
    private var pendingExportWriteAttempted = false
    private var pendingExportCount = 0
    private var pendingExportMode = ""
    private var pendingProof: ByteArray? = null
    private fun pendingExportTempFile() = File(filesDir, "pending-export.bin")
    private fun persistPreparedExport(batch: String, count: Int, bytes: ByteArray,
                                      mode: String, recipientFp: String) {
        ExportFileLogic.verifyPayload(bytes, mode)
        val hash = ExportFileLogic.atomicWritePrivate(
            pendingExportTempFile(), bytes, mode)
        wallet.exportPendingBatch = batch
        wallet.exportPendingCount = count
        wallet.exportPendingSha256 = hash
        wallet.exportPendingMode = mode
        wallet.exportPendingRecipientFp = recipientFp
        wallet.save()
    }
    private fun deletePreparedExport() {
        try { pendingExportTempFile().delete() } catch (_: Exception) {}
        try { File(filesDir, "pending-export.bin.tmp").delete() } catch (_: Exception) {}
        wallet.exportPendingBatch = null; wallet.exportPendingCount = 0
        wallet.exportPendingSha256 = ""; wallet.exportPendingMode = ""
        wallet.exportPendingRecipientFp = ""
        try { wallet.save() } catch (_: Exception) {}
    }
    private fun restorePreparedExport(): Boolean {
        if (pendingExportBatch != null) return true
        val batch = wallet.exportPendingBatch ?: return false
        if (wallet.fileOut.none { it.batch == batch }) return false
        val temp = pendingExportTempFile()
        if (!temp.exists() || temp.length() == 0L) return false
        return try {
            val bytes = temp.readBytes()
            ExportFileLogic.verifyPayload(bytes, wallet.exportPendingMode)
            require(ExportFileLogic.sha256Hex(bytes) == wallet.exportPendingSha256) {
                "pending export hash mismatch"
            }
            pendingExportBatch = batch
            pendingExportCount = wallet.exportPendingCount
            pendingExportMode = wallet.exportPendingMode
            pendingExportFileWritten = false
            pendingExportWriteAttempted = false
            if (pendingExportMode == "sealed") {
                pendingSealedExport = bytes; pendingExport = null
            } else {
                // Password itself is never persisted. Payload can be
                // saved again, but password must be known to recipient;
                // reclaim remains available if it was lost.
                pendingExport = bytes to ""; pendingSealedExport = null
            }
            true
        } catch (e: Exception) { false }
    }
    private fun clearPendingExportPayload() {
        pendingExport = null; pendingSealedExport = null
        pendingExportBatch = null; pendingExportFileWritten = false
        pendingExportWriteAttempted = false
        pendingExportCount = 0; pendingExportMode = ""
    }
    private fun exportBlocked(): Boolean {
        if (pendingExportBatch != null) {
            status("Finish the reserved coin file export below first: " +
                "its coins are already deducted and not spendable.")
            return true
        }
        if (pendingPassword != null) {
            status("Save or discard the password of the coin file already " +
                "exported below first: its coins are already deducted.")
            return true
        }
        return false
    }
    private fun makeEncrypted(count: Int, passwordIn: String): Boolean {
        if (exportBlocked()) return false
        if (count <= 0 || count > wallet.spendable) { status("Coins not available: ${wallet.spendable}"); return false }
        showProgress(5, "Export: reserving $count coins\u2026")
        val (batch, coins) = try { wallet.reserveForFile(count) } catch (e: Exception) {
            clearProgress("Export not created: ${e.message}. Coins unchanged."); return false }
        try {
            showProgress(20, "Export: signing package for $count coins\u2026")
            val password = passwordIn.ifEmpty { Wallet.generatePassword() }
            val pkg = Wallet.signedPackage(coins, batch, identity)
            require(Wallet.openSignedPackage(pkg).coins.map { it.id } == coins.map { it.id }) {
                "export package verification failed"
            }
            wallet.updateOutgoing(batch, Crypto.sha512Hex(pkg), "", "prepared")
            showProgress(50, "Export: encrypting $count coins\u2026")
            val encrypted = Wallet.encryptPassword(pkg, password)
            showProgress(75, "Export: verifying encrypted file for $count coins\u2026")
            require(Wallet.openSignedPackage(
                Wallet.decryptPassword(encrypted, password)).coins.size == coins.size) {
                "export decrypt verification failed"
            }
            showProgress(90, "Export: writing verified private temp file\u2026")
            persistPreparedExport(batch, coins.size, encrypted, "password", "")
            showProgress(100, "Export ready: choose destination file", critical = false)
            pendingSealedExport = null
            pendingExport = encrypted to password
            pendingExportBatch = batch; pendingExportFileWritten = false
            pendingExportWriteAttempted = false
            pendingExportCount = coins.size; pendingExportMode = "password"
            refreshCounts()
            return true
        } catch (e: Exception) {
            // No file was written: safe to release the reservation.
            try { wallet.releaseFileReservation(batch) } catch (_: Exception) {}
            deletePreparedExport()
            clearPendingExportPayload(); refreshCounts()
            clearProgress("Export not created: ${e.message}. Coins unchanged.")
            return false
        }
    }
    private fun makeSealed(count: Int, recipientPk: ByteArray): Boolean {
        if (exportBlocked()) return false
        if (count <= 0 || count > wallet.spendable) { status("Coins not available: ${wallet.spendable}"); return false }
        showProgress(5, "Export: reserving $count coins\u2026")
        val (batch, coins) = try { wallet.reserveForFile(count) } catch (e: Exception) {
            clearProgress("Export not created: ${e.message}. Coins unchanged."); return false }
        try {
            showProgress(20, "Export: signing package for $count coins\u2026")
            val pkg = Wallet.signedPackage(coins, batch, identity)
            require(Wallet.openSignedPackage(pkg).coins.map { it.id } == coins.map { it.id }) {
                "export package verification failed"
            }
            // Sealed mode: no password is generated, shown or saved.
            showProgress(50, "Export: sealing $count coins to payment key\u2026")
            val sealed = Wallet.encryptKem(pkg, recipientPk)
            showProgress(75, "Export: verifying sealed file for $count coins\u2026")
            ExportFileLogic.verifyPayload(sealed, "sealed")
            val recipientFp = Crypto.fingerprint(recipientPk)
            wallet.updateOutgoing(batch, Crypto.sha512Hex(pkg), recipientFp, "prepared")
            if (recipientFp == paymentKey.fingerprint) {
                require(Wallet.openSignedPackage(
                    paymentKey.openSealed(sealed)).coins.map { it.id } ==
                    coins.map { it.id }) { "sealed export decrypt verification failed" }
            }
            showProgress(90, "Export: writing verified private temp file\u2026")
            persistPreparedExport(batch, coins.size, sealed, "sealed", recipientFp)
            showProgress(100, "Export ready: choose destination file", critical = false)
            pendingExport = null
            pendingSealedExport = sealed
            pendingExportBatch = batch; pendingExportFileWritten = false
            pendingExportWriteAttempted = false
            pendingExportCount = coins.size; pendingExportMode = "sealed"
            refreshCounts()
            return true
        } catch (e: Exception) {
            // No file was written: safe to release the reservation.
            try { wallet.releaseFileReservation(batch) } catch (_: Exception) {}
            deletePreparedExport()
            clearPendingExportPayload(); refreshCounts()
            clearProgress("Export not created: ${e.message}. Coins unchanged.")
            return false
        }
    }
    private fun startSealedExport(count: Int, recipientPk: ByteArray) {
        showProgress(1, "Export: preparing $count coins. Do not close the app\u2026")
        thread {
            val ok = makeSealed(count, recipientPk)
            runOnUiThread { if (ok) saveExportFile() }
        }
    }
    private fun startPasswordExport(count: Int, password: String) {
        showProgress(1, "Export: preparing $count coins. Do not close the app\u2026")
        thread {
            val ok = makeEncrypted(count, password)
            runOnUiThread { if (ok) saveExportFile() }
        }
    }
    private fun saveExportFile() {
        val sealed = pendingSealedExport != null
        try {
            startActivityForResult(Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE); type = "application/zip"
                putExtra(Intent.EXTRA_TITLE,
                    if (sealed) "offchaincoin-sealed.zip" else "wallet.zip")
            }, REQ_EXPORT_ZIP)
        } catch (e: Exception) {
            // v31: never auto-release once prepared. Destination may
            // have been created (even 0-byte) or app may be killed;
            // private temp payload allows retry, reclaim to pending
            // is the explicit safe exit.
            refreshCounts(); showExportDisk()
            status("Export picker could not open. $pendingExportCount coins " +
                "stay reserved and not spendable: retry saving, or reclaim to pending below.")
        }
    }
    private fun saveExportPasswordFile() {
        try {
            startActivityForResult(Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE); type = "text/plain"
                putExtra(Intent.EXTRA_TITLE, "wallet.pass.txt")
            }, REQ_EXPORT_PASS)
        } catch (e: Exception) {
            // Coin file already exported and coins deducted: only the
            // password file is missing, retry stays available below.
            showExportDisk()
            status("Coin file exported and $pendingExportCount coins deducted. " +
                "Password file was not saved: save it below.")
        }
    }
    private fun showExportDisk() {
        restorePreparedExport()
        content.removeAllViews(); content.addView(screenTitle("Export Coin"))
        content.addView(label("Available coins: ${wallet.spendable}", 15f, secondary))
        // v22: same principle as QR generation. The deduction happens
        // before the file picker, not after the file exists.
        content.addView(label("Exporting deducts the coins before the file is " +
            "saved. After the file is written the batch stays reserved " +
            "awaiting the recipient signed delivery receipt. Reclaim is " +
            "blocked for 7 days. Payment is final only after recipient " +
            "Verify succeeds or you import the signed receipt.",
            14f, Color.RED, true))
        content.addView(btn("Import signed delivery receipt", false) {
            startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE); type = "*/*"
            }, REQ_RECEIPT_IMPORT)
        }.apply { layoutParams = LinearLayout.LayoutParams(-1, -2)
            .apply { topMargin = dp(8); bottomMargin = dp(8) } })
        if (pendingPassword != null) {
            content.addView(label("Coin file already exported: $pendingExportCount " +
                "coins deducted. Only its password file still has to be saved.",
                15f, primary, true).apply {
                layoutParams = LinearLayout.LayoutParams(-1, -2)
                    .apply { topMargin = dp(12); bottomMargin = dp(8) } })
            content.addView(btn("Save password file") { saveExportPasswordFile() })
            content.addView(btn("Discard password (file stays exported)", false) {
                pendingPassword = null; pendingExportCount = 0; showExportDisk()
                status("Password discarded. The exported coin file and the " +
                    "deduction are unchanged.")
            }.apply { layoutParams = LinearLayout.LayoutParams(-1, -2)
                .apply { topMargin = dp(8) } })
        }
        // Every reserved batch (including one left over from a crash
        // or restart after reserving) stays listed until the user
        // confirms the file was delivered or reclaims it to pending.
        // Leaving this screen never returns the coins to the balance.
        val fileBatches = ReservedBatchLogic.groups(
            wallet.fileOut.map {
                ReservedBatchLogic.Entry(it.batch, it.coin.id, it.coin)
            }, pendingExportBatch)
        if (fileBatches.isNotEmpty()) {
            content.addView(label("Reserved coin file exports (already deducted)",
                16f, onSurface, true).apply {
                layoutParams = LinearLayout.LayoutParams(-2, -2)
                    .apply { topMargin = dp(16); bottomMargin = dp(8) } })
            for ((batch, coins) in fileBatches) {
                val meta = wallet.outgoing[batch]
                content.addView(label("${coins.size} coins reserved" +
                    if (batch == pendingExportBatch) " (export in progress)"
                    else " (awaiting signed delivery receipt)" +
                    "\nBatch ${batch.take(8)}" +
                    (meta?.let { "\nReclaim available after " +
                        java.time.Instant.ofEpochSecond(it.reclaimNotBefore).toString() } ?: ""),
                    15f, secondary))
                if (batch == pendingExportBatch && !pendingExportFileWritten &&
                    (pendingExport != null || pendingSealedExport != null)) {
                    content.addView(btn("Retry saving this coin file", false) {
                        saveExportFile() })
                }
                content.addView(btn("Confirm file delivered (${coins.size} coins)", false) {
                    try {
                        val done = wallet.confirmFileDelivery(batch)
                        if (batch == wallet.exportPendingBatch) deletePreparedExport()
                        if (batch == pendingExportBatch) {
                            val keepPassword = pendingPassword
                            val keepCount = pendingExportCount
                            clearPendingExportPayload()
                            pendingPassword = keepPassword
                            pendingExportCount = if (keepPassword != null) keepCount else 0
                        }
                        refreshCounts(); showExportDisk()
                        status("File delivery confirmed: $done coins removed permanently")
                    } catch (e: Exception) {
                        status("Could not confirm yet: ${e.message}. " +
                            "Coins stay reserved and not spendable.")
                    }
                })
                val reclaimAt = wallet.outgoing[batch]?.reclaimNotBefore ?: Long.MAX_VALUE
                val reclaimReady = wallet.reclaimAllowedNow(batch)
                content.addView(btn(if (reclaimReady)
                    "Reclaim ${coins.size} coins (file not delivered)"
                    else "Reclaim blocked for 7 days (awaiting receipt)", false) {
                    if (!reclaimReady) {
                        status("Reclaim blocked for 7 days after export " +
                            "(device clock changes do not unlock it). " +
                            "Import the signed delivery receipt to confirm delivery.")
                        refreshTrustedTimeHint()
                        return@btn
                    }
                    AlertDialog.Builder(this)
                        .setTitle("Reclaim exported coins?")
                        .setMessage("Only reclaim if the coin file was NOT " +
                            "delivered to anyone and every copy is destroyed. " +
                            "Anyone holding the file (and its password, or the " +
                            "payment key it is sealed to) may already own " +
                            "these coins.\n\nReclaimed coins do not return to " +
                            "your balance: they go to Pending Verification with " +
                            "a new seed and only a validator can make them " +
                            "spendable again. If the file was already redeemed, " +
                            "Verify will remove them from pending as already redeemed.")
                        .setNegativeButton("Keep reserved", null)
                        .setPositiveButton("Reclaim to pending") { _, _ ->
                            try {
                                val done = wallet.reclaimFile(batch)
                                if (batch == wallet.exportPendingBatch) deletePreparedExport()
                                if (batch == pendingExportBatch) {
                                    val keepPassword = pendingPassword
                                    val keepCount = pendingExportCount
                                    clearPendingExportPayload()
                                    pendingPassword = keepPassword
                                    pendingExportCount =
                                        if (keepPassword != null) keepCount else 0
                                }
                                refreshCounts(); showExportDisk()
                                status("$done coins moved to Pending Verification. " +
                                    "Tap Verify when online.")
                            } catch (e: Exception) {
                                status("Reclaim failed: ${e.message}. " +
                                    "Coins stay reserved and not spendable.")
                            }
                        }
                        .show()
                })
            }
        }
        val count = input("Number of coins to export", numeric = true).apply { setText("10") }
        content.addView(count)
        content.addView(label("Seal to a trusted contact (no password, only their " +
            "payment key opens it):", 15f, secondary))
        if (contacts.list.isEmpty())
            content.addView(label("No trusted contacts yet. Add one from My Payment Key.", 14f, secondary))
        for (c in contacts.list) {
            content.addView(btn("Seal to ${c.name}\n${c.fingerprint.take(12)}…", false) {
                startSealedExport(count.text.toString().toIntOrNull() ?: 0, c.publicKey)
            }.apply { textSize = 16f; typeface = uiTypefaceBold; minHeight = dp(64)
                text = SpannableString("Seal to ${c.name}\n${c.fingerprint.take(12)}…").apply {
                    setSpan(RelativeSizeSpan(0.78f), length - 13, length,
                        Spanned.SPAN_EXCLUSIVE_EXCLUSIVE) }
                layoutParams = LinearLayout.LayoutParams(-1, -2)
                .apply { topMargin = dp(4); bottomMargin = dp(4) } })
        }
        ensurePaymentKey()
        content.addView(btn("Seal to myself (vault backup)", false) {
            val pk = try { PaymentKey.parsePayload(currentPaymentPayload().first).publicKey }
                catch (e: Exception) { status("Payment key error: ${e.message}"); return@btn }
            startSealedExport(count.text.toString().toIntOrNull() ?: 0, pk)
        }.apply { layoutParams = LinearLayout.LayoutParams(-1, -2)
            .apply { topMargin = dp(8); bottomMargin = dp(12) } })
        val passLabel = label("Password protection (recipient has no payment key):", 15f, secondary)
        val pass = input("Password (optional) — Leave empty to auto-generate")
        val passBtn = btn("Export with password") {
            startPasswordExport(count.text.toString().toIntOrNull() ?: 0, pass.text.toString().trim())
        }
        passLabel.visibility = View.GONE; pass.visibility = View.GONE
        passBtn.visibility = View.GONE
        val passToggle = btn("Use password instead (no payment key)", false) {
            passLabel.visibility = View.VISIBLE; pass.visibility = View.VISIBLE
            passBtn.visibility = View.VISIBLE
        }
        passToggle.setOnClickListener {
            passLabel.visibility = View.VISIBLE; pass.visibility = View.VISIBLE
            passBtn.visibility = View.VISIBLE; passToggle.visibility = View.GONE
        }
        content.addView(passToggle.apply {
            layoutParams = LinearLayout.LayoutParams(-1, -2)
                .apply { topMargin = dp(8); bottomMargin = dp(8) } })
        content.addView(passLabel); content.addView(pass); content.addView(passBtn)
        if (ExportFileLogic.recoveryProofExportVisible(BuildConfig.DEBUG)) {
        content.addView(btn("Export recovery exempt proof (valid coins, no deduction)", false) {
            ensurePaymentKey()
            val proof = ExportFileLogic.recoveryProofJson(
                wallet.valid.filter { it.id !in wallet.reservedIds },
                paymentKey.fingerprint, BuildConfig.VERSION_CODE)
            ExportFileLogic.verifyPayload(proof, "proof")
            pendingProof = proof
            try {
                startActivityForResult(Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
                    addCategory(Intent.CATEGORY_OPENABLE); type = "application/json"
                    putExtra(Intent.EXTRA_TITLE, "recovery-exempt-proof.json")
                }, REQ_RECOVERY_PROOF)
            } catch (e: Exception) {
                pendingProof = null
                status("Recovery proof picker could not open: ${e.message}")
            }
        }.apply { layoutParams = LinearLayout.LayoutParams(-1, -2)
            .apply { topMargin = dp(12) } })
        }
        statusView = label("", 14f, secondary); content.addView(statusView)
        content.addView(backBtn())
    }
    // ---------- Signed delivery receipt (v33) ----------
    private var pendingReceipt: ByteArray? = null
    private fun makeDeliveryReceipt(batch: String, kind: String,
                                    packageHash: String,
                                    coinIds: List<Long>): ByteArray {
        val paymentFp = currentPaymentPayload().second
        val receipt = DeliveryReceiptLogic.create(batch, kind, packageHash,
            coinIds, paymentFp, identity.fingerprint,
            System.currentTimeMillis() / 1000, identity.signPk) { msg ->
            dev.offchaincoin.pq.PqIdentityHelper.sign(
                identity.signSk, identity.signPk, msg)
        }
        val bytes = DeliveryReceiptLogic.encode(receipt)
        // Private durable copy: recipient can re-save/share after exit.
        val tmp = File(filesDir, "last-delivery-receipt.json.tmp")
        tmp.writeBytes(bytes)
        val target = File(filesDir, "last-delivery-receipt.json")
        if (!tmp.renameTo(target)) { target.writeBytes(bytes); tmp.delete() }
        return bytes
    }
    private fun showDeliveryReceipt(receipt: ByteArray, count: Int, added: Int) {
        pendingReceipt = receipt
        content.removeAllViews(); content.addView(screenTitle("Signed delivery receipt"))
        content.addView(label("Imported $added of $count coins as Pending Verification. " +
            "Payment is NOT final yet: it becomes final only after Verify " +
            "succeeds, or after the sender imports this signed receipt. " +
            "Send the receipt to the sender now; importing it confirms " +
            "delivery and disables sender reclaim.", 15f, Color.RED, true))
        content.addView(btn("Save delivery receipt file") {
            startActivityForResult(Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE); type = "application/json"
                putExtra(Intent.EXTRA_TITLE, "offchaincoin-delivery-receipt.json")
            }, REQ_RECEIPT_SAVE)
        }.apply { layoutParams = LinearLayout.LayoutParams(-1, -2)
            .apply { topMargin = dp(12) } })
        content.addView(btn("Share delivery receipt", false) {
            val send = Intent(Intent.ACTION_SEND).apply {
                type = "application/json"
                putExtra(Intent.EXTRA_TEXT, String(receipt, Charsets.UTF_8))
                putExtra(Intent.EXTRA_SUBJECT, "OffChainCoin signed delivery receipt")
            }
            try { startActivity(Intent.createChooser(send, "Share delivery receipt")) }
            catch (e: Exception) { status("No sharing app available") }
        }.apply { layoutParams = LinearLayout.LayoutParams(-1, -2)
            .apply { topMargin = dp(8) } })
        content.addView(btn("Verify coins now", false) {
            showMain(); verifyCoins()
        }.apply { layoutParams = LinearLayout.LayoutParams(-1, -2)
            .apply { topMargin = dp(8) } })
        statusView = label("", 14f, secondary); content.addView(statusView)
        content.addView(backBtn())
        refreshCounts()
    }
    private fun importDeliveryReceipt(bytes: ByteArray) {
        try {
            val receipt = DeliveryReceiptLogic.parse(bytes)
            DeliveryReceiptLogic.verifySignature(receipt) { pk, msg, sig ->
                dev.offchaincoin.pq.PqIdentityHelper.verify(pk, msg, sig)
            }
            wallet.ensureOutgoingMetadata()
            val now = System.currentTimeMillis() / 1000
            val done = when (receipt.kind) {
                "file" -> {
                    val coins = wallet.fileOut.filter { it.batch == receipt.batch }
                    require(coins.isNotEmpty()) {
                        "no reserved file batch matches this receipt; " +
                        "it may already be confirmed or reclaimed" }
                    val meta = wallet.outgoing[receipt.batch]
                    DeliveryReceiptLogic.validateAgainst(receipt, "file",
                        coins.map { it.coin.id }, meta?.packageHash ?: "",
                        meta?.recipientPaymentFingerprint ?: "",
                        meta?.createdAt ?: 0, now)
                    val n = wallet.confirmFileDelivery(receipt.batch)
                    if (receipt.batch == wallet.exportPendingBatch)
                        deletePreparedExport()
                    if (receipt.batch == pendingExportBatch)
                        clearPendingExportPayload()
                    n
                }
                "qr" -> {
                    val coins = wallet.qrOut.filter { it.batch == receipt.batch }
                    require(coins.isNotEmpty()) {
                        "no reserved QR batch matches this receipt; " +
                        "it may already be confirmed or reclaimed" }
                    val meta = wallet.outgoing[receipt.batch]
                    DeliveryReceiptLogic.validateAgainst(receipt, "qr",
                        coins.map { it.coin.id }, meta?.packageHash ?: "",
                        meta?.recipientPaymentFingerprint ?: "",
                        meta?.createdAt ?: 0, now)
                    val n = wallet.confirmQrDelivery(receipt.batch)
                    if (receipt.batch == qrBatch) {
                        qrBatch = null; qrCoins = emptyList(); qrBitmap = null
                    }
                    n
                }
                else -> throw IllegalArgumentException("unsupported receipt kind")
            }
            refreshCounts(); showMain()
            status("Signed delivery receipt verified: $done coins delivery " +
                "confirmed. Reclaim is now impossible for this batch.")
        } catch (e: Exception) {
            status("Delivery receipt rejected: ${e.message}")
        }
    }
    private var importUri: Uri? = null
    private fun showImport() {
        content.removeAllViews(); content.addView(screenTitle("Import Coin"))
        val fileLabel = label("No file selected", 15f, secondary)
        content.addView(btn("Select coin ZIP file", false) {
            startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE); type = "*/*"
            }, REQ_IMPORT)
        })
        content.addView(fileLabel)
        content.addView(label("Sealed files open automatically with your payment key. " +
            "Password is only needed for password-protected files. " +
            "A node issuance coins.txt file imports as pending until verified.", 14f, secondary))
        val pass = input("Password (only if password-protected)"); content.addView(pass)
        content.addView(btn("Import & Verify") {
            val uri = importUri ?: run { status("Select the file first"); return@btn }
            val password = pass.text.toString().trim()
            thread {
                try {
                    showProgress(10, "Import: reading coin file\u2026")
                    val enc = contentResolver.openInputStream(uri)!!.readBytes()
                    showProgress(35, "Import: opening and verifying coin file (${enc.size} bytes)\u2026")
                    // Node issuance: plain coins.txt (id//seed per line)
                    // from admin.py issue. Bearer like a QR coin: imports
                    // as PENDING only, a validator must rotate the seed
                    // before it can be spent, so a fake file gains nothing.
                    val issued = try { Wallet.parseCoinsTxt(enc) } catch (e: Exception) { null }
                    var receipt: ByteArray? = null
                    var receiptCount = 0
                    val added = if (issued != null) wallet.addPending(issued) else {
                        val pkg = when {
                            Wallet.isKemSealed(enc) -> {
                                currentPaymentPayload(); paymentKey.openSealed(enc) }
                            Wallet.isPasswordSealed(enc) -> {
                                require(password.isNotEmpty()) { "this file needs its password" }
                                Wallet.decryptPassword(enc, password) }
                            else -> throw IllegalArgumentException("unrecognized coin file")
                        }
                        val opened = Wallet.openSignedPackage(pkg)
                        val n = wallet.addPending(opened.coins)
                        receipt = makeDeliveryReceipt(opened.transferId, "file",
                            Crypto.sha512Hex(pkg), opened.coins.map { it.id })
                        receiptCount = opened.coins.size
                        n
                    }
                    showProgress(85, "Import: saving $added pending coins\u2026")
                    clearProgress()
                    if (receipt != null) {
                        val r = receipt!!
                        runOnUiThread { showDeliveryReceipt(r, receiptCount, added) }
                    } else if (added == 0) status("Coins already present: duplicates rejected")
                    else {
                        status("Imported $added coins, pending verification")
                        runOnUiThread { showMain() }; verifyCoins()
                    }
                } catch (e: Exception) { clearProgress("Import failed: ${e.message}") }
            }
        })
        statusView = label("", 14f, secondary); content.addView(statusView)
        content.addView(backBtn())
        importFileLabel = fileLabel
    }
    private var importFileLabel: TextView? = null


    // ---------- My Payment Key / Trusted contacts ----------
    private var scanForContact = false
    private var pendingContactName = ""
    /**
     * Current payment-key payload + fingerprint, recomputed and
     * verified against disk at call time. Share/Save must use this at
     * click time, never a payload captured when a screen was drawn:
     * the key may have been regenerated or restored since then.
     */
    private fun currentPaymentPayload(): Pair<String, String> {
        ensurePaymentKey()
        val payload = paymentKey.verifiedPayload(pinKey)
        return payload to PaymentKey.parsePayload(payload).fingerprint
    }

    private fun showPaymentKey() {
        ensurePaymentKey()
        content.removeAllViews(); content.addView(screenTitle("My Payment Key"))
        val payload = try { currentPaymentPayload().first } catch (e: Exception) {
            // Includes pair self-test failure: never show/share the key,
            // but always leave the restore path open.
            content.addView(label("Payment key not ready: ${e.message}",
                15f, secondary))
            content.addView(btn("Restore payment key from backup", false) {
                showRestoreKey() }.apply {
                layoutParams = LinearLayout.LayoutParams(-1, -2).apply {
                    topMargin = dp(12) } })
            content.addView(backBtn()); return
        }
        val fp = PaymentKey.parsePayload(payload).fingerprint
        content.addView(label("Share this key so people can seal coin files to you. " +
            "Only your wallet opens them, no password. Compare the fingerprint " +
            "with the sender before trusting a payment.", 15f, secondary))
        content.addView(label("Fingerprint: $fp", 17f, primary, true).apply {
            setTextIsSelectable(true)
            layoutParams = LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(8); bottomMargin = dp(8) } })
        content.addView(label("Key pair self-test: OK", 14f, secondary))
        val qr = ImageView(this).apply {
            scaleType = ImageView.ScaleType.FIT_XY
            layoutParams = LinearLayout.LayoutParams(dp(340), dp(340)).apply {
                gravity = Gravity.CENTER_HORIZONTAL }
            setImageBitmap(makeQrBitmap(payload)) }
        content.addView(qr)
        content.addView(label(payload, 11f, secondary).apply { setTextIsSelectable(true) })
        content.addView(btn("Share payment key", false) {
            // Recompute + verify at click time: never share the payload
            // captured when this screen was drawn.
            try {
                val (currentPayload, currentFp) = currentPaymentPayload()
                if (currentFp != fp) { showPaymentKey()
                    status("Payment key changed: showing current key $currentFp")
                    return@btn }
                val send = Intent(Intent.ACTION_SEND).apply {
                    type = "text/plain"; putExtra(Intent.EXTRA_TEXT, currentPayload)
                    putExtra(Intent.EXTRA_SUBJECT, "OffChainCoin payment key $currentFp") }
                try { startActivity(Intent.createChooser(send, "Share payment key")) }
                catch (e: Exception) { status("No sharing app available") }
            } catch (e: Exception) { status("Payment key error: ${e.message}") }
        }.apply { layoutParams = LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(12) } })
        content.addView(btn("Save payment key file", false) {
            try {
                val (_, currentFp) = currentPaymentPayload()
                if (currentFp != fp) { showPaymentKey()
                    status("Payment key changed: showing current key $currentFp")
                    return@btn }
                startActivityForResult(Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
                    addCategory(Intent.CATEGORY_OPENABLE); type = "text/plain"
                    putExtra(Intent.EXTRA_TITLE, "offchaincoin-payment-key-$currentFp.txt")
                }, REQ_KEY_SAVE)
            } catch (e: Exception) { status("Payment key error: ${e.message}") }
        }.apply { layoutParams = LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(8) } })
        content.addView(btn("Backup payment key (vault recovery)", false) { showBackupKey() }
            .apply { layoutParams = LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(8) } })
        content.addView(btn("Restore payment key from backup", false) { showRestoreKey() }
            .apply { layoutParams = LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(8) } })
        content.addView(btn("Trusted contacts (${contacts.list.size})", false) { showContacts() }
            .apply { layoutParams = LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(8) } })
        content.addView(btn("Regenerate payment key", false) {
            val currentFp = try { currentPaymentPayload().second }
                catch (e: Exception) { status("Payment key error: ${e.message}"); return@btn }
            if (currentFp != fp) { showPaymentKey()
                status("Payment key changed: showing current key $currentFp"); return@btn }
            AlertDialog.Builder(this)
                .setTitle("Regenerate payment key?")
                .setMessage("Warning: coin files sealed to your current key " +
                    "($currentFp) will become unreadable, including vault backups. " +
                    "Contacts will need your new key. This cannot be undone.")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Regenerate") { _, _ ->
                    thread {
                        try {
                            paymentKey.regenerate(pinKey ?: throw Exception("wallet locked"))
                            wallet.save()
                            status("New payment key: ${paymentKey.fingerprint}")
                            runOnUiThread { showPaymentKey() }
                        } catch (e: Exception) { status("Regenerate failed: ${e.message}") }
                    }
                }.show()
        }.apply { layoutParams = LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(8) } })
        statusView = label("", 14f, secondary); content.addView(statusView)
        content.addView(backBtn())
    }

    // ---------- Payment key backup / recovery ----------
    private var pendingBackupPayload: String? = null
    private var backupSheetBitmap: Bitmap? = null
    private var restorePayload: String? = null
    private val restoreQrParts = mutableSetOf<String>()
    private var scanForBackup = false
    private var imageForBackup = false

    private fun showBackupKey() {
        ensurePaymentKey()
        content.removeAllViews(); content.addView(screenTitle("Backup payment key"))
        val fp = paymentKey.fingerprint
        if (fp == null) {
            content.addView(label("Payment key not ready. Unlock the wallet first.", 15f, secondary))
            content.addView(backBtn()); return
        }
        content.addView(label("If you lose this phone, this backup is the only way to " +
            "recover the coins in your quantum vault (files sealed to yourself) and " +
            "payments sealed to key $fp.", 15f, secondary))
        content.addView(label("WARNING: whoever holds the backup file or printed QR " +
            "AND its password owns those vault coins. Guard it like physical gold: " +
            "USB stick, printed sheet at home, never the same channel as the password.",
            15f, Color.RED, true).apply {
            layoutParams = LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(8) } })
        val pass = input("Backup password (at least 12 characters)", password = true)
        val pass2 = input("Repeat backup password", password = true)
        content.addView(pass); content.addView(pass2)
        val result = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        content.addView(btn("Create encrypted backup") {
            val p1 = pass.text.toString(); val p2 = pass2.text.toString()
            if (p1.length < 12) { status("Backup password must be at least 12 characters"); return@btn }
            if (p1 != p2) { status("Backup passwords do not match"); return@btn }
            status("Encrypting backup\\u2026")
            thread {
                try {
                    // Sync memory with disk first; label the backup with
                    // the fingerprint verified at creation time.
                    val currentFp = currentPaymentPayload().second
                    val payload = paymentKey.exportBackup(p1)
                    require(PaymentKey.backupFingerprint(payload) == currentFp) {
                        "payment key changed; reopen My Payment Key" }
                    pendingBackupPayload = payload
                    backupSheetBitmap = makeBackupSheet(payload, currentFp)
                    runOnUiThread {
                        result.removeAllViews()
                        result.addView(label("Encrypted backup ready for key $currentFp. " +
                            "Save the file AND/OR the printable QR sheet now.", 15f, primary, true))
                        result.addView(btn("Save backup file", false) {
                            startActivityForResult(Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
                                addCategory(Intent.CATEGORY_OPENABLE); type = "text/plain"
                                putExtra(Intent.EXTRA_TITLE, "offchaincoin-key-backup-$currentFp.txt")
                            }, REQ_BACKUP_SAVE)
                        }.apply { layoutParams = LinearLayout.LayoutParams(-1, -2)
                            .apply { topMargin = dp(8) } })
                        result.addView(btn("Save printable QR sheet (PNG)", false) {
                            startActivityForResult(Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
                                addCategory(Intent.CATEGORY_OPENABLE); type = "image/png"
                                putExtra(Intent.EXTRA_TITLE, "offchaincoin-key-backup-$currentFp.png")
                            }, REQ_BACKUP_QR_SAVE)
                        }.apply { layoutParams = LinearLayout.LayoutParams(-1, -2)
                            .apply { topMargin = dp(8) } })
                        val chunks = PaymentKey.backupQrChunks(payload)
                        result.addView(label("The QR sheet has ${chunks.size} numbered codes: " +
                            "print it and keep it with the password stored separately.",
                            14f, secondary))
                        status("Encrypted backup ready: save it now")
                    }
                } catch (e: Exception) { status("Backup failed: ${e.message}") }
            }
        })
        content.addView(result)
        statusView = label("", 14f, secondary); content.addView(statusView)
        content.addView(backBtn())
    }

    /** Printable sheet: numbered QR parts + fingerprint + warning. */
    private fun makeBackupSheet(payload: String, fp: String): Bitmap {
        val chunks = PaymentKey.backupQrChunks(payload)
        val qrSize = 1100; val header = 260; val labelH = 90
        val bmp = Bitmap.createBitmap(1200, header + chunks.size * (qrSize + labelH),
            Bitmap.Config.ARGB_8888)
        val canvas = Canvas(bmp); canvas.drawColor(Color.WHITE)
        val paint = Paint().apply { color = Color.BLACK; textSize = 44f; isFakeBoldText = true }
        canvas.drawText("OffChainCoin payment key backup", 50f, 70f, paint)
        paint.textSize = 36f; paint.isFakeBoldText = false
        canvas.drawText("Fingerprint: $fp", 50f, 130f, paint)
        canvas.drawText("Encrypted: useless without its password.", 50f, 185f, paint)
        canvas.drawText("Whoever holds this sheet + password owns the vault coins.", 50f, 240f, paint)
        chunks.forEachIndexed { i, chunk ->
            val y = header + i * (qrSize + labelH)
            paint.textSize = 40f; paint.isFakeBoldText = true
            canvas.drawText("Part ${i + 1} of ${chunks.size}", 50f, (y + 60).toFloat(), paint)
            val qr = makeQrBitmap(chunk)
            canvas.drawBitmap(qr, null,
                android.graphics.Rect(50, y + labelH, 50 + qrSize, y + labelH + qrSize), null)
        }
        return bmp
    }

    private fun showRestoreKey() {
        ensurePaymentKey()
        content.removeAllViews(); content.addView(screenTitle("Restore payment key"))
        content.addView(label("Restore your payment key on this phone from an encrypted " +
            "backup file, or by scanning every numbered QR part of the printed sheet. " +
            "After restoring, vault files sealed to that key open again.", 15f, secondary))
        content.addView(label("Current key on this phone: ${paymentKey.fingerprint ?: "none"}",
            15f, primary, true).apply {
            layoutParams = LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(8) } })
        if (restoreQrParts.isNotEmpty())
            content.addView(label("Backup QR parts collected: ${restoreQrParts.size}. " +
                "Keep scanning until the set is complete.", 15f, secondary))
        content.addView(btn("Import backup file") {
            startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE); type = "*/*"
            }, REQ_RESTORE_FILE)
        }.apply { layoutParams = LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(12) } })
        content.addView(btn("Scan backup QR part", false) {
            scanForBackup = true
            startActivityForResult(Intent(this, ScanQrActivity::class.java), REQ_QR_CAMERA)
        }.apply { layoutParams = LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(8) } })
        content.addView(btn("Import backup QR from image", false) {
            imageForBackup = true
            startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE); type = "image/*"
            }, REQ_QR_IMAGE)
        }.apply { layoutParams = LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(8) } })
        if (restoreQrParts.isNotEmpty())
            content.addView(btn("Discard collected QR parts", false) {
                restoreQrParts.clear(); showRestoreKey() }
                .apply { layoutParams = LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(8) } })
        statusView = label("", 14f, secondary); content.addView(statusView)
        content.addView(backBtn())
    }

    private fun onRestorePayload(payload: String) {
        val backupFp = try { PaymentKey.backupFingerprint(payload) } catch (e: Exception) {
            status("Invalid backup: ${e.message}"); return }
        restorePayload = payload
        content.removeAllViews(); content.addView(screenTitle("Restore payment key"))
        content.addView(label("Backup fingerprint: $backupFp", 16f, primary, true))
        content.addView(label("Current key on this phone: ${paymentKey.fingerprint ?: "none"}",
            15f, secondary))
        if (backupFp == paymentKey.fingerprint)
            content.addView(label("This backup is the key already on this phone. " +
                "Restoring it changes nothing.", 15f, secondary))
        val pass = input("Backup password", password = true)
        content.addView(pass)
        content.addView(btn("Decrypt and verify backup") {
            val password = pass.text.toString()
            if (password.isEmpty()) { status("Enter the backup password"); return@btn }
            status("Decrypting and verifying\\u2026")
            thread {
                try {
                    val backup = PaymentKey.decryptBackup(payload, password)
                    runOnUiThread { confirmRestore(backup) }
                } catch (e: Exception) { status("Restore failed: ${e.message}") }
            }
        })
        statusView = label("", 14f, secondary); content.addView(statusView)
        content.addView(backBtn())
    }

    private fun confirmRestore(backup: PaymentKey.Companion.Backup) {
        val current = paymentKey.fingerprint
        if (backup.fingerprint == current) {
            status("Backup verified: this key is already on this phone (${backup.fingerprint})")
            showPaymentKey(); return
        }
        AlertDialog.Builder(this)
            .setTitle("Replace payment key?")
            .setMessage("Backup verified. Fingerprint ${backup.fingerprint} matches its " +
                "public key and the secret key passed the encap/decap test.\n\n" +
                "Current key: ${current ?: "none"}\nRestored key: ${backup.fingerprint}\n\n" +
                "WARNING: replacing the current key makes coin files sealed to it " +
                "unreadable on this phone, including its vault backups, unless you " +
                "also have that key's backup. This cannot be undone.")
            .setNegativeButton("Cancel") { _, _ ->
                backup.secretKey.fill(0); status("Restore cancelled, key unchanged") }
            .setPositiveButton("Replace key") { _, _ ->
                thread {
                    try {
                        paymentKey.store(pinKey ?: throw Exception("wallet locked"),
                            backup.publicKey, backup.secretKey)
                        wallet.save()
                        backup.secretKey.fill(0); restoreQrParts.clear(); restorePayload = null
                        status("Payment key restored: ${backup.fingerprint}. " +
                            "Vault files sealed to it open again.")
                        runOnUiThread { showPaymentKey() }
                    } catch (e: Exception) { status("Restore failed: ${e.message}") }
                }
            }.show()
    }

    private fun onBackupQrPart(text: String) {
        try {
            restoreQrParts += text.trim()
            val payload = PaymentKey.assembleBackupQr(restoreQrParts)
            if (payload == null) {
                status("Backup QR part collected (${restoreQrParts.size} so far): scan the next part")
                showRestoreKey()
            } else {
                status("All backup QR parts collected and checksum verified")
                onRestorePayload(payload)
            }
        } catch (e: Exception) {
            status("Invalid backup QR: ${e.message}"); showRestoreKey() }
    }

    private fun showContacts() {
        content.removeAllViews(); content.addView(screenTitle("Trusted contacts"))
        content.addView(label("Contacts you can seal coin files to. Verify each " +
            "fingerprint with its owner before sending important payments.", 15f, secondary))
        val name = input("Contact name (required)")
        content.addView(name)
        if (contacts.list.isEmpty())
            content.addView(label("No contacts yet.", 15f, secondary))
        for (c in contacts.list) {
            content.addView(LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
                background = card(Color.WHITE, primaryContainer)
                setPadding(dp(16), dp(10), dp(8), dp(10))
                layoutParams = LinearLayout.LayoutParams(-1, -2)
                    .apply { topMargin = dp(6); bottomMargin = dp(6) }
                addView(LinearLayout(this@MainActivity).apply {
                    orientation = LinearLayout.VERTICAL
                    layoutParams = LinearLayout.LayoutParams(0, -2, 1f)
                    addView(label(c.name, 17f, onSurface, true))
                    addView(label(c.fingerprint, 13f, secondary))
                })
                addView(btn("Rename", false) {
                    val n = name.text.toString().trim()
                    if (n.isEmpty()) status("Type the new name in the field above first")
                    else if (contacts.rename(c.fingerprint, n)) {
                        wallet.save()
                        status("Contact renamed: $n"); showContacts() }
                })
                addView(btn("Delete", false) {
                    contacts.remove(c.fingerprint); wallet.save()
                    status("Contact deleted"); showContacts() })
            })
        }
        content.addView(btn("Scan payment key QR") {
            if (name.text.toString().trim().isEmpty()) {
                status("Enter a contact name first"); return@btn }
            pendingContactName = name.text.toString().trim(); scanForContact = true
            startActivityForResult(Intent(this, ScanQrActivity::class.java), REQ_QR_CAMERA)
        })
        content.addView(btn("Import payment key file", false) {
            if (name.text.toString().trim().isEmpty()) {
                status("Enter a contact name first"); return@btn }
            pendingContactName = name.text.toString().trim()
            startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE); type = "*/*"
            }, REQ_CONTACT_FILE)
        }.apply { layoutParams = LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(8) } })
        statusView = label("", 14f, secondary); content.addView(statusView)
        content.addView(backBtn())
    }
    private fun addContactFromPayload(text: String) {
        try {
            val parsed = PaymentKey.parsePayload(text)
            if (parsed.fingerprint == paymentKey.fingerprint) {
                status("That is your own payment key"); return }
            if (contacts.add(pendingContactName, parsed)) {
                wallet.save()
                status("Contact added: ${pendingContactName.trim()} (${parsed.fingerprint.take(12)}…)")
            }
            else status("Contact already present: ${parsed.fingerprint}")
            showContacts()
        } catch (e: Exception) { status("Invalid payment key: ${e.message}") }
    }

    // ---------- QR ----------
    private var qrCoins: List<Coin> = emptyList()
    private var qrBatch: String? = null
    private var qrBitmap: Bitmap? = null
    private fun showExportQr() {
        content.removeAllViews(); content.addView(screenTitle("Export QR Code"))
        content.addView(label("Available coins: ${wallet.spendable} (max 10 per QR)", 15f, secondary))
        // v21 (Daniele): a bearer QR can be scanned without sender
        // confirmation, so generation itself deducts the coins.
        content.addView(label("Generating a QR deducts the coins immediately. " +
            "Batch stays reserved awaiting signed delivery receipt; " +
            "reclaim is blocked for 7 days. Payment is final only after " +
            "recipient Verify succeeds or you import the signed receipt.",
            14f, Color.RED, true))
        content.addView(btn("Import signed delivery receipt", false) {
            startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE); type = "*/*"
            }, REQ_RECEIPT_IMPORT)
        }.apply { layoutParams = LinearLayout.LayoutParams(-1, -2)
            .apply { topMargin = dp(8); bottomMargin = dp(8) } })
        val count = input("Number of coins", numeric = true).apply { setText("1") }
        content.addView(count)
        val preview = ImageView(this).apply {
            scaleType = ImageView.ScaleType.FIT_XY
            layoutParams = LinearLayout.LayoutParams(dp(340), dp(340)).apply {
                gravity = Gravity.CENTER_HORIZONTAL }
            qrBitmap?.let { setImageBitmap(it) } }
        content.addView(btn("Generate QR and deduct coins") {
            val n = (count.text.toString().toIntOrNull() ?: 0).coerceIn(0, 10)
            if (n <= 0 || n > wallet.spendable) { status("Coins not available"); return@btn }
            try {
                // Reserve durably FIRST, only then build/show the code:
                // there is no moment where a scannable QR exists while
                // the coins are still spendable in this wallet.
                val (batch, coins) = wallet.reserveForQr(n)
                qrBatch = batch; qrCoins = coins
                // OCCPQ3 binds batch for signed delivery receipt.
                val payload = "OCCPQ3//$batch//" + coins.joinToString("//") {
                    "${it.id.toString(36)}//" + Base64.encodeToString(
                        it.seedHex.chunked(2).map { h -> h.toInt(16).toByte() }.toByteArray(),
                        Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP) }
                wallet.updateOutgoing(batch, Crypto.sha512Hex(payload.toByteArray()),
                    "", "awaiting-receipt")
                qrBitmap = makeQrBitmap(payload)
                refreshCounts(); showExportQr()
                status("QR generated: $n coins deducted and reserved. " +
                    "Show it to the receiver, then confirm delivery.")
            } catch (e: Exception) { status("QR not generated: ${e.message}") }
        })
        content.addView(preview)
        if (qrBitmap != null && qrBatch != null) {
            content.addView(btn("Save QR image", false) {
                startActivityForResult(Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
                    addCategory(Intent.CATEGORY_OPENABLE); type = "image/png"
                    putExtra(Intent.EXTRA_TITLE, "qr_${System.currentTimeMillis()}.png")
                }, REQ_QR_SAVE)
            })
        }
        // Every reserved batch (including one left over from an app
        // restart after generation) stays listed until the user
        // explicitly confirms delivery or reclaims it. Leaving this
        // screen never returns the coins to the balance.
        val batches = ReservedBatchLogic.groups(
            wallet.qrOut.map {
                ReservedBatchLogic.Entry(it.batch, it.coin.id, it.coin)
            }, qrBatch)
        if (batches.isNotEmpty()) {
            content.addView(label("Reserved QR payments (already deducted)", 16f, onSurface, true)
                .apply { layoutParams = LinearLayout.LayoutParams(-2, -2)
                    .apply { topMargin = dp(16); bottomMargin = dp(8) } })
            for ((batch, coins) in batches) {
                val meta = wallet.outgoing[batch]
                content.addView(label("${coins.size} coins reserved" +
                    if (batch == qrBatch) " (QR shown above)"
                    else " (awaiting signed delivery receipt)" +
                    "\nBatch ${batch.take(8)}" +
                    (meta?.let { "\nReclaim available after " +
                        java.time.Instant.ofEpochSecond(it.reclaimNotBefore).toString() } ?: ""),
                    15f, secondary))
                content.addView(btn("Confirm delivery of ${coins.size} coins", false) {
                    val done = wallet.confirmQrDelivery(batch)
                    if (batch == qrBatch) { qrBatch = null; qrCoins = emptyList(); qrBitmap = null }
                    refreshCounts(); showExportQr()
                    status("Delivery confirmed: $done coins removed permanently")
                })
                val reclaimAt = wallet.outgoing[batch]?.reclaimNotBefore ?: Long.MAX_VALUE
                val reclaimReady = wallet.reclaimAllowedNow(batch)
                content.addView(btn(if (reclaimReady)
                    "Reclaim ${coins.size} coins (not delivered)"
                    else "Reclaim blocked for 7 days (awaiting receipt)", false) {
                    if (!reclaimReady) {
                        status("Reclaim blocked for 7 days after export " +
                            "(device clock changes do not unlock it). " +
                            "Import the signed delivery receipt to confirm delivery.")
                        refreshTrustedTimeHint()
                        return@btn
                    }
                    AlertDialog.Builder(this)
                        .setTitle("Reclaim QR coins?")
                        .setMessage("Only reclaim if the receiver did NOT scan or " +
                            "photograph this QR. Anyone who scanned it may already " +
                            "hold the coins.\n\nReclaimed coins do not return to " +
                            "your balance: they go to Pending Verification and only " +
                            "a validator can make them spendable again. If the " +
                            "receiver already redeemed them, Verify will remove them from pending as already redeemed.")
                        .setNegativeButton("Keep reserved", null)
                        .setPositiveButton("Reclaim to pending") { _, _ ->
                            val done = wallet.reclaimQr(batch)
                            if (batch == qrBatch) {
                                qrBatch = null; qrCoins = emptyList(); qrBitmap = null }
                            refreshCounts(); showExportQr()
                            status("$done coins moved to Pending Verification. " +
                                "Tap Verify when online.")
                        }
                        .show()
                })
            }
        }
        statusView = label("", 14f, secondary); content.addView(statusView)
        content.addView(backBtn())
    }
    /** EC level L = lowest density (screen display); margin 4 modules;
     *  integer-scale rendering, no interpolation blur. */
    private fun makeQrBitmap(payload: String): Bitmap {
        val hints = mapOf(EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.L,
            EncodeHintType.MARGIN to 4, EncodeHintType.CHARACTER_SET to "UTF-8")
        val matrix = QRCodeWriter().encode(payload, BarcodeFormat.QR_CODE, 0, 0, hints)
        val scale = maxOf(1, 1200 / matrix.width)
        val size = matrix.width * scale
        return Bitmap.createBitmap(size, size, Bitmap.Config.ARGB_8888).apply {
            for (x in 0 until matrix.width) for (y in 0 until matrix.height) {
                val c = if (matrix[x, y]) Color.BLACK else Color.WHITE
                for (dx in 0 until scale) for (dy in 0 until scale)
                    setPixel(x * scale + dx, y * scale + dy, c)
            }
        }
    }
    private fun showImportQr() {
        content.removeAllViews(); content.addView(screenTitle("Import QR Code"))
        content.addView(label("Scan the QR with the camera, or import it from a saved image.", 15f, secondary))
        content.addView(btn("Scan QR Code") {
            // Live camera scanner (Camera2 + ZXing), NOT a still photo.
            startActivityForResult(Intent(this, ScanQrActivity::class.java), REQ_QR_CAMERA)
        })
        content.addView(btn("Import QR from image", false) {
            startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE); type = "image/*"
            }, REQ_QR_IMAGE)
        })
        statusView = label("", 14f, secondary); content.addView(statusView)
        content.addView(backBtn())
    }
    private fun decodeQr(bitmap: Bitmap): String? {
        val w = bitmap.width; val h = bitmap.height
        val pixels = IntArray(w * h); bitmap.getPixels(pixels, 0, w, 0, 0, w, h)
        val reader = MultiFormatReader().apply { setHints(mapOf(
            DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
            DecodeHintType.TRY_HARDER to true)) }
        return try {
            reader.decodeWithState(BinaryBitmap(HybridBinarizer(
                RGBLuminanceSource(w, h, pixels)))).text
        } catch (e: Exception) { null }
    }
    private fun importQrPayload(payload: String) {
        val clean = payload.trim()
        val parts = clean.split("//")
        val version = parts.firstOrNull()
        val batch = if (version == "OCCPQ3") parts.getOrNull(1) else null
        val start = if (version == "OCCPQ3") 2 else 1
        if ((version != "OCCPQ1" && version != "OCCPQ2" && version != "OCCPQ3") ||
            parts.size < start + 2 || (parts.size - start) % 2 != 0 ||
            (version == "OCCPQ3" && batch?.matches(Regex("[A-Za-z0-9-]{8,64}")) != true)) {
            status("Invalid QR format"); return
        }
        val coins = mutableListOf<Coin>()
        for (i in start until parts.size step 2) {
            val coin = try {
                if (version == "OCCPQ1") {
                    val id = parts[i].toLongOrNull(); val seed = parts[i + 1]
                    if (id == null || id <= 0 || !seed.matches(Regex("[0-9a-fA-F]{64}"))) null
                    else Coin(id, seed.lowercase())
                } else {
                    val id = parts[i].toLongOrNull(36)
                    val seedBytes = Base64.decode(parts[i + 1],
                        Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
                    if (id == null || id <= 0 || seedBytes.size != 32) null
                    else Coin(id, seedBytes.joinToString("") { "%02x".format(it) })
                }
            } catch (e: Exception) { null }
            if (coin == null) { status("Invalid QR format"); return }
            coins += coin
        }
        val added = wallet.addPending(coins)
        if (batch != null) {
            try {
                val receipt = makeDeliveryReceipt(batch, "qr",
                    Crypto.sha512Hex(clean.toByteArray()), coins.map { it.id })
                showDeliveryReceipt(receipt, coins.size, added)
                return
            } catch (e: Exception) {
                status("Imported $added QR coins; receipt failed: ${e.message}")
            }
        }
        if (added == 0) { status("QR coins already present: duplicates rejected"); return }
        status("Imported $added coins from QR, pending verification")
        showMain(); verifyCoins()
    }


    // ---------- Hardware attestation check (v35; BT enforced v37) ----------
    private fun showAttestation() {
        content.removeAllViews(); content.addView(screenTitle("Attestation check"))
        content.addView(label("Hardware proof that this phone runs the official " +
            "signed app (Android Key Attestation, TEE/StrongBox). Bluetooth " +
            "transfers exchange this proof reciprocally and reject a " +
            "peer whose proof is unavailable or invalid, before any " +
            "coins move.", 14f, secondary))
        val out = label("", 14f, onSurface); 
        content.addView(btn("Run self-test on this phone") {
            out.text = "Running\u2026"
            thread {
                val r = Attestation.selfTest()
                runOnUiThread { out.text = r.summary("This phone") +
                    if (r.rootFp.isNotEmpty()) "\nRoot: ${r.rootFp}" else "" }
            }
        })
        content.addView(btn("Check online attestation (bootstrap server)", false) {
            val base = bootstrapSlots().firstOrNull { it.isNotBlank() }
            if (base == null) { out.text = "No bootstrap server configured."; return@btn }
            out.text = "Contacting $base\u2026"
            thread {
                val msg = Attestation.onlineDiagnostic(base)
                runOnUiThread { out.text = msg }
            }
        })
        content.addView(out)
        statusView = label("", 14f, secondary); content.addView(statusView)
        content.addView(backBtn())
    }

    /** Fetch PQ-signed validator time in background (v38 reclaim
     *  clock anchor for future exports / reclaim decisions). */
    private fun refreshTrustedTimeHint() {
        Thread {
            try {
                val t = Online.trustedServerTime(bootstrapSlots())
                if (t > 0) runOnUiThread { wallet.observeTrustedServerTime(t) }
            } catch (e: Exception) { /* offline: monotonic clock only */ }
        }.start()
    }

    // ---------- Bootstrap / Verify ----------
    private fun bootstrapSlots(): List<String> =
        (0 until 4).map { prefs.getString("bootstrap_$it", "") ?: "" }
    private fun showBootstrap() {
        content.removeAllViews(); content.addView(screenTitle("Bootstrap servers"))
        content.addView(label("Addresses used to fetch the validator list (/servers) when an " +
            "online verification starts. The pinned genesis validator is tried last " +
            "automatically, and only a validator table signed by it (or by a previously " +
            "learned validator) is accepted. Learned active validators are also tried; " +
            "if every known address is excluded or down, enter a current validator " +
            "address here.", 14f, secondary))
        wallet.learnedValidators?.let {
            content.addView(label("Learned validators: ${it.participants.size} " +
                "(membership epoch ${it.epoch})", 14f, secondary))
        }
        val fields = (0 until 4).map { i ->
            input("https://validator.example.com").apply {
                setText(bootstrapSlots()[i]); content.addView(this) } }
        content.addView(btn("Save settings") {
            try {
                val urls = fields.map { Online.validateBaseUrl(it.text.toString()) }
                require(urls.filter { it.isNotEmpty() }.distinct().size ==
                    urls.count { it.isNotEmpty() }) { "Duplicate addresses" }
                prefs.edit().apply { urls.forEachIndexed { i, u -> putString("bootstrap_$i", u) } }.commit()
                wallet.save()
                status("Settings saved"); showMain()
            } catch (e: Exception) { status(e.message ?: "Invalid URL") }
        })
        content.addView(btn("Clear all slots", false) {
            prefs.edit().apply { (0 until 4).forEach { putString("bootstrap_$it", "") } }.commit()
            wallet.save()
            showBootstrap()
        })
        statusView = label("", 14f, secondary); content.addView(statusView)
        content.addView(backBtn())
    }
    private fun verifyCoins() {
        if (!wallet.integrityOk) {
            status("Operations blocked: wallet state anchor check failed")
            return
        }
        showProgress(1, "Verify: starting\u2026")
        thread {
            val msg = try {
                Online.verifyPending(wallet, bootstrapSlots(), cacheDir) { percent, text ->
                    showProgress(percent, text)
                }
            } catch (e: Exception) { e.message ?: "Verification error" }
            clearProgress(msg); refreshCounts()
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (resultCode != RESULT_OK) {
            if (requestCode == REQ_QR_CAMERA) { scanForContact = false; scanForBackup = false
                status("Scan cancelled or camera permission denied") }
            if (requestCode == REQ_EXPORT_ZIP) {
                // v31: picker cancel/exit may leave a created 0-byte
                // destination. Never confirm and never auto-release:
                // prepared private temp allows retry; explicit reclaim
                // moves coins to pending for validator rotation.
                restorePreparedExport()
                clearProgress(); refreshCounts(); showExportDisk()
                status("Export not confirmed: destination may be empty or incomplete. " +
                    "$pendingExportCount coins stay reserved and not spendable. " +
                    "Retry saving this coin file, or reclaim to pending below.")
                return
            }
            if (requestCode == REQ_EXPORT_PASS) {
                // The coin file was already written and its coins
                // deducted before this step: cancelling the password
                // file NEVER returns the coins.
                showExportDisk()
                if (pendingPassword == null)
                    status("Password file was not saved. If a coin file was " +
                        "exported, its coins are already deducted.")
                else status("Coin file exported and $pendingExportCount coins " +
                    "deducted. Password file was not saved: save it below.")
            }
            return
        }
        when (requestCode) {
            REQ_EXPORT_ZIP -> {
                val batch = pendingExportBatch
                val sealed = pendingSealedExport
                val enc = pendingExport
                if (batch == null || (sealed == null && enc == null)) {
                    status("Export state lost: coins stay reserved if listed " +
                        "in Export Coin, not spendable.")
                    showExportDisk(); return
                }
                val uri = data?.data
                if (uri == null) {
                    // No destination: do not confirm, batch stays
                    // reserved and recoverable in Export Coin.
                    showExportDisk()
                    status("Export file not written: $pendingExportCount coins " +
                        "stay reserved and not spendable. Retry below.")
                    return
                }
                val bytes = sealed ?: enc!!.first
                val mode = if (sealed != null) "sealed" else "password"
                pendingExportWriteAttempted = true
                try {
                    ExportFileLogic.verifyPayload(bytes, mode)
                    val pfd = contentResolver.openFileDescriptor(uri, "wt")
                        ?: throw Exception("could not open the destination file")
                    pfd.use { descriptor ->
                        FileOutputStream(descriptor.fileDescriptor).use { out ->
                            var written = 0
                            while (written < bytes.size) {
                                val n = minOf(65536, bytes.size - written)
                                out.write(bytes, written, n); written += n
                                showProgress(10 + 70 * written / bytes.size,
                                    "Export: writing $pendingExportCount coins " +
                                    "($written/${bytes.size} bytes)\u2026")
                            }
                            out.flush(); out.fd.sync()
                        }
                    }
                    showProgress(90, "Export: reading back and verifying destination file\u2026")
                    val readback = contentResolver.openInputStream(uri)?.use { it.readBytes() }
                    ExportFileLogic.verifyReadback(bytes, readback, mode)
                    showProgress(100, "Export file verified: $pendingExportCount coins", critical = false)
                } catch (e: Exception) {
                    // Null stream / write error / partial write: do NOT
                    // confirm. Batch stays reserved (not spendable) and
                    // can be retried, confirmed or reclaimed to pending.
                    clearProgress(); showExportDisk()
                    status("Export NOT confirmed: ${e.message}. " +
                        "$pendingExportCount coins stay reserved and not " +
                        "spendable. Retry below, or reclaim to pending.")
                    return
                }
                // File exists and read-back verified. v33: do NOT
                // auto-confirm a payment to someone else. Batch stays
                // reserved awaiting signed delivery receipt; reclaim
                // blocked 7 days. Seal-to-self vault is same owner, so
                // confirm immediately.
                pendingExportFileWritten = true
                val count = pendingExportCount
                val meta = wallet.outgoing[batch]
                val sealToSelf = sealed != null &&
                    meta?.recipientPaymentFingerprint == paymentKey.fingerprint
                var confirmError: String? = null
                try {
                    if (sealToSelf) wallet.confirmFileDelivery(batch)
                    else wallet.updateOutgoing(batch, meta?.packageHash ?: "",
                        meta?.recipientPaymentFingerprint ?: "",
                        "awaiting-receipt")
                    if (batch == wallet.exportPendingBatch) deletePreparedExport()
                } catch (e: Exception) { confirmError = e.message }
                if (sealed != null) {
                    clearPendingExportPayload(); refreshCounts(); clearProgress()
                    showExportDisk()
                    status(if (sealToSelf)
                        "Vault file exported and verified: $count coins deducted."
                    else
                        "Sealed coin file exported and verified: $count coins " +
                        "reserved awaiting signed delivery receipt. Payment " +
                        "is final only after recipient Verify or receipt import." +
                        (confirmError?.let { " State save warning: $it" } ?: ""))
                    return
                }
                pendingPassword = enc!!.second
                pendingExport = null; pendingSealedExport = null
                pendingExportBatch = null
                pendingExportCount = count
                refreshCounts()
                if (confirmError != null)
                    status("Coin file exported; awaiting-receipt state warning: " +
                        "$confirmError. Now save the password file.")
                saveExportPasswordFile()
            }
            REQ_EXPORT_PASS -> {
                // Coins were deducted when the coin file was written;
                // this step only saves the password text.
                val uri = data?.data
                val password = pendingPassword
                if (uri == null || password == null) {
                    showExportDisk()
                    status("Coin file exported and $pendingExportCount coins " +
                        "deducted. Password file was not saved: save it below.")
                    return
                }
                try {
                    val out = contentResolver.openOutputStream(uri)
                        ?: throw Exception("could not open the destination file")
                    out.use { it.write(password.toByteArray()); it.flush() }
                } catch (e: Exception) {
                    showExportDisk()
                    status("Coin file exported and $pendingExportCount coins " +
                        "deducted. Password file could not be written: " +
                        "${e.message}. Save it below.")
                    return
                }
                pendingPassword = null
                val count = pendingExportCount; pendingExportCount = 0
                refreshCounts(); showExportDisk()
                status("Coin file and password exported: $count coins reserved " +
                    "awaiting signed delivery receipt. Payment is final only " +
                    "after recipient Verify or receipt import.")
            }
            REQ_RECOVERY_PROOF -> {
                if (!ExportFileLogic.recoveryProofExportVisible(BuildConfig.DEBUG)) {
                    pendingProof = null
                    status("Recovery proof export is not available in release builds")
                    showExportDisk(); return
                }
                val uri = data?.data; val proof = pendingProof
                if (uri == null || proof == null) {
                    status("Recovery proof not saved"); showExportDisk(); return
                }
                try {
                    val pfd = contentResolver.openFileDescriptor(uri, "wt")
                        ?: throw Exception("could not open destination")
                    pfd.use { descriptor ->
                        FileOutputStream(descriptor.fileDescriptor).use { out ->
                            out.write(proof); out.flush(); out.fd.sync()
                        }
                    }
                    val readback = contentResolver.openInputStream(uri)?.use { it.readBytes() }
                    ExportFileLogic.verifyReadback(proof, readback, "proof")
                    pendingProof = null
                    showExportDisk()
                    status("Recovery exempt proof saved and verified: " +
                        "${wallet.valid.count { it.id !in wallet.reservedIds }} valid coins, no deduction. " +
                        "Check file size is not 0 before using it.")
                } catch (e: Exception) {
                    showExportDisk()
                    status("Recovery proof NOT confirmed: ${e.message}. Retry; no coins deducted.")
                }
            }
            REQ_RECEIPT_SAVE -> {
                val uri = data?.data ?: return
                val receipt = pendingReceipt ?: run {
                    status("Delivery receipt not available"); return }
                try {
                    val pfd = contentResolver.openFileDescriptor(uri, "wt")
                        ?: throw Exception("could not open destination")
                    pfd.use { descriptor ->
                        FileOutputStream(descriptor.fileDescriptor).use { out ->
                            out.write(receipt); out.flush(); out.fd.sync()
                        }
                    }
                    val readback = contentResolver.openInputStream(uri)?.use { it.readBytes() }
                    require(readback != null && readback.contentEquals(receipt)) {
                        "receipt read-back mismatch" }
                    status("Signed delivery receipt saved and verified. Send it to the sender.")
                } catch (e: Exception) {
                    status("Delivery receipt NOT saved: ${e.message}. Retry saving.")
                }
            }
            REQ_RECEIPT_IMPORT -> {
                val uri = data?.data ?: return
                thread {
                    try {
                        val bytes = contentResolver.openInputStream(uri)!!.readBytes()
                        runOnUiThread { importDeliveryReceipt(bytes) }
                    } catch (e: Exception) {
                        status("Delivery receipt import failed: ${e.message}")
                    }
                }
            }
            REQ_IMPORT -> { importUri = data?.data
                importFileLabel?.text = data?.data?.lastPathSegment ?: "wallet.zip" }
            REQ_QR_SAVE -> {
                val uri = data?.data ?: return
                contentResolver.openOutputStream(uri)?.use {
                    qrBitmap?.compress(Bitmap.CompressFormat.PNG, 100, it) }
                status("QR image saved. Coins are already deducted: confirm delivery once received.")
            }
            REQ_QR_IMAGE -> {
                val uri = data?.data ?: return
                val bmp = contentResolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it) }
                val text = bmp?.let { decodeQr(it) }
                if (text == null) { imageForBackup = false; status("No QR found in the image") }
                else if (imageForBackup) { imageForBackup = false; onBackupQrPart(text) }
                else importQrPayload(text)
            }
            REQ_QR_CAMERA -> {
                val text = data?.getStringExtra("qr_text")
                if (text.isNullOrEmpty()) { scanForBackup = false
                    status("No QR detected: retry or import from image") }
                else if (scanForBackup) { scanForBackup = false; onBackupQrPart(text) }
                else if (scanForContact) { scanForContact = false; addContactFromPayload(text) }
                else importQrPayload(text)
            }
            REQ_KEY_SAVE -> {
                val uri = data?.data ?: return
                // Recompute + verify again at write time, in case the
                // key changed while the file picker was open.
                try {
                    val (currentPayload, currentFp) = currentPaymentPayload()
                    contentResolver.openOutputStream(uri)?.use {
                        it.write(currentPayload.toByteArray()) }
                    status("Payment key file saved ($currentFp)")
                } catch (e: Exception) {
                    status("Payment key file not saved: ${e.message}") }
            }
            REQ_BACKUP_SAVE -> {
                val uri = data?.data ?: return
                contentResolver.openOutputStream(uri)?.use {
                    it.write((pendingBackupPayload ?: "").toByteArray()) }
                status("Encrypted key backup file saved. Guard it like physical gold.")
            }
            REQ_BACKUP_QR_SAVE -> {
                val uri = data?.data ?: return
                contentResolver.openOutputStream(uri)?.use {
                    backupSheetBitmap?.compress(Bitmap.CompressFormat.PNG, 100, it) }
                status("Printable QR backup sheet saved. Print it and guard it.")
            }
            REQ_RESTORE_FILE -> {
                val uri = data?.data ?: return
                thread {
                    try {
                        val text = contentResolver.openInputStream(uri)!!
                            .readBytes().toString(Charsets.UTF_8)
                        runOnUiThread { onRestorePayload(text) }
                    } catch (e: Exception) { status("Restore import failed: ${e.message}") }
                }
            }
            REQ_CONTACT_FILE -> {
                val uri = data?.data ?: return
                thread {
                    try {
                        val text = contentResolver.openInputStream(uri)!!
                            .readBytes().toString(Charsets.UTF_8)
                        runOnUiThread { addContactFromPayload(text) }
                    } catch (e: Exception) { clearProgress("Import failed: ${e.message}") }
                }
            }
        }
    }
    private var pendingPassword: String? = null
    companion object {
        private const val REQ_EXPORT_ZIP = 10; private const val REQ_EXPORT_PASS = 11
        private const val REQ_IMPORT = 12; private const val REQ_QR_SAVE = 13
        private const val REQ_QR_IMAGE = 14; private const val REQ_QR_CAMERA = 15
        private const val REQ_KEY_SAVE = 16; private const val REQ_CONTACT_FILE = 17
        private const val REQ_BACKUP_SAVE = 18; private const val REQ_BACKUP_QR_SAVE = 19
        private const val REQ_RESTORE_FILE = 20
        private const val REQ_RECOVERY_PROOF = 21
        private const val REQ_RECEIPT_SAVE = 22
        private const val REQ_RECEIPT_IMPORT = 23
    }

    private fun identityFile() = File(filesDir, "pq-identity.bin")

    /** Runtime SHA-256 of this installed app's signing certificate. */
    private fun ownSignerDigest(): String {
        val pm = packageManager
        val certs: List<ByteArray> = if (Build.VERSION.SDK_INT >= 28) {
            val info = pm.getPackageInfo(packageName,
                PackageManager.GET_SIGNING_CERTIFICATES)
            val si = info.signingInfo
            (if (si.hasMultipleSigners()) si.apkContentsSigners
             else si.signingCertificateHistory).map { it.toByteArray() }
        } else {
            @Suppress("DEPRECATION")
            pm.getPackageInfo(packageName, PackageManager.GET_SIGNATURES)
                .signatures.map { it.toByteArray() }
        }
        require(certs.size == 1) { "expected exactly one signer" }
        return SignerAnchor.digestOf(certs[0])
    }
    private fun signerAnchorOk(): Boolean = try {
        SignerAnchor.isPinned(ownSignerDigest())
    } catch (_: Exception) { false }

    private fun loadOrCreateIdentity(): Protocol.Identity {
        val f = identityFile(); val sizes = intArrayOf(2080, 2048, 1088, 1316)
        if (f.exists() && f.length() == sizes.sum().toLong()) {
            val buf = f.readBytes(); var off = 0
            val parts = sizes.map { n -> buf.copyOfRange(off, off + n).also { off += n } }
            return Protocol.Identity(parts[0], parts[1], parts[2], parts[3])
        }
        val id = Protocol.Identity.generate()
        // Atomic write: a truncated identity file would force native
        // keygen on every reopen (slow devices look hung on splash).
        val tmp = File(filesDir, "pq-identity.bin.tmp")
        java.io.FileOutputStream(tmp).use { out ->
            out.write(id.signPk + id.signSk + id.kemPk + id.kemSk)
            out.flush(); out.fd.sync()
        }
        if (!tmp.renameTo(f)) { f.writeBytes(tmp.readBytes()); tmp.delete() }
        return id
    }
}
