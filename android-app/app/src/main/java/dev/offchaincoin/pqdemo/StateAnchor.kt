package dev.offchaincoin.pqdemo

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.security.KeyStore
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory

/**
 * v42 anti-rollback / anti-tamper state anchor (Daniele, 2026-12-26).
 *
 * Threat closed: back up the wallet database, spend coins offline
 * (Bluetooth/QR/file), restore the old database, spend the same coins
 * again. The deduct-on-generate reservation lives in the database, so
 * a database rollback used to resurrect spent coins locally; only the
 * validator seed rotation caught it at redemption, first redeemer
 * wins. For the Bluetooth protocol that is not enough: the receiver
 * accepts already-valid coins offline.
 *
 * Mechanism: Android Keystore cannot store arbitrary data, and any
 * hash/MAC file in app data rolls back together with the database.
 * What cannot be rolled back by restoring app data is the set of
 * Keystore key aliases: they live in the TEE/StrongBox keystore,
 * outside app data, and are not part of any app backup. So the anchor
 * state (monotonic counter + SHA-512 of the canonical wallet state)
 * is encoded in the ALIAS of a hardware-backed AES key that is never
 * used for encryption. Every state mutation:
 *   1. creates the next anchor key (counter+1, new state hash),
 *   2. writes the database atomically (tmp + fsync + rename),
 *   3. deletes the previous anchor key.
 * A crash between 1 and 3 leaves two consecutive anchors; at startup
 * the database hash decides which side of the commit point the crash
 * happened on and the other anchor is deleted (see
 * [StateAnchorLogic.decide]). After a completed mutation only the
 * newest anchor exists, so a restored old database matches no anchor
 * and startup fails closed before any coin operation.
 *
 * The alias carries the base64url SHA-512 digest (86 chars); the hash
 * itself is not secret (it is already the wallet file fingerprint
 * class of value), and alias enumeration requires this app's UID.
 */
object StateAnchorLogic {
    const val ALIAS_PREFIX = "occ-state-anchor-v1-"
    const val HASH_HEX_LENGTH = 128 // SHA-512

    data class Anchor(val counter: Long, val hashHex: String) {
        val alias: String get() = aliasOf(counter, hashHex)
    }

    sealed class Decision {
        /** State matches [counter]; delete [deleteAliases] (crash
         *  recovery of the interrupted side of a commit). */
        data class Ok(val counter: Long, val deleteAliases: List<String>) : Decision()
        /** No anchor and pre-anchor (v41 or fresh) state: create the
         *  first anchor. Trust-on-first-use: tampering before the
         *  upgrade cannot be detected, and is declared as such. */
        object Migrate : Decision()
        /** Rollback, tampering or anchor deletion: fail closed. */
        data class Tamper(val reason: String) : Decision()
    }

    fun aliasOf(counter: Long, hashHex: String): String {
        require(counter > 0) { "anchor counter must be positive" }
        require(hashHex.matches(Regex("[0-9a-f]{$HASH_HEX_LENGTH}"))) {
            "anchor hash must be lowercase SHA-512 hex" }
        return ALIAS_PREFIX + counter + "-" + base64UrlEncode(hexToBytes(hashHex))
    }

    fun parseAlias(alias: String): Anchor? {
        if (!alias.startsWith(ALIAS_PREFIX)) return null
        val rest = alias.removePrefix(ALIAS_PREFIX)
        val dash = rest.indexOf('-')
        if (dash <= 0) return null
        val counter = rest.substring(0, dash).toLongOrNull() ?: return null
        if (counter <= 0) return null
        val digest = base64UrlDecode(rest.substring(dash + 1)) ?: return null
        if (digest.size != 64) return null
        val hashHex = digest.joinToString("") { "%02x".format(it) }
        // Canonical form only: a re-encoded alias must round-trip.
        if (aliasOf(counter, hashHex) != alias) return null
        return Anchor(counter, hashHex)
    }

    /**
     * Startup decision. [anchoredFormat] is true when the wallet file
     * carries the v42 anchor-format marker, i.e. this state was
     * written by an anchored build and an anchor must exist.
     */
    fun decide(anchors: List<Anchor>, currentHashHex: String,
               anchoredFormat: Boolean): Decision {
        if (anchors.isEmpty()) {
            return if (anchoredFormat) Decision.Tamper(
                "wallet state anchor is missing: the database was " +
                "written by an anchored build but no hardware anchor " +
                "exists (anchor deleted or app data restored on " +
                "another phone)")
            else Decision.Migrate
        }
        val sorted = anchors.sortedBy { it.counter }
        if (sorted.map { it.counter }.toSet().size != sorted.size)
            return Decision.Tamper(
                "duplicate wallet state anchor counters: state was " +
                "tampered with or restored inconsistently")
        val newest = sorted.last()
        if (newest.hashHex == currentHashHex)
            return Decision.Ok(newest.counter,
                sorted.dropLast(1).map { it.alias })
        // Crash between creating the next anchor and committing the
        // database: exactly two consecutive anchors, database still
        // at the older state. The mutation never returned to its
        // caller, so no artifact (QR/file/Bluetooth batch) was ever
        // externalized from it; deleting the pending anchor is safe.
        if (sorted.size == 2 && sorted[1].counter == sorted[0].counter + 1 &&
            sorted[0].hashHex == currentHashHex)
            return Decision.Ok(sorted[0].counter, listOf(sorted[1].alias))
        return Decision.Tamper(
            "wallet database does not match the hardware state " +
            "anchor (counter ${newest.counter}): the database was " +
            "rolled back or modified outside the app")
    }

    private fun hexToBytes(hex: String): ByteArray =
        ByteArray(hex.length / 2) {
            ((Character.digit(hex[it * 2], 16) shl 4) +
                Character.digit(hex[it * 2 + 1], 16)).toByte()
        }

    private const val B64 =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

    fun base64UrlEncode(data: ByteArray): String {
        val out = StringBuilder()
        var i = 0
        while (i + 3 <= data.size) {
            val v = ((data[i].toInt() and 0xff) shl 16) or
                ((data[i + 1].toInt() and 0xff) shl 8) or
                (data[i + 2].toInt() and 0xff)
            out.append(B64[(v shr 18) and 63]).append(B64[(v shr 12) and 63])
                .append(B64[(v shr 6) and 63]).append(B64[v and 63])
            i += 3
        }
        val rem = data.size - i
        if (rem == 1) {
            val v = (data[i].toInt() and 0xff) shl 16
            out.append(B64[(v shr 18) and 63]).append(B64[(v shr 12) and 63])
        } else if (rem == 2) {
            val v = ((data[i].toInt() and 0xff) shl 16) or
                ((data[i + 1].toInt() and 0xff) shl 8)
            out.append(B64[(v shr 18) and 63]).append(B64[(v shr 12) and 63])
                .append(B64[(v shr 6) and 63])
        }
        return out.toString()
    }

    fun base64UrlDecode(text: String): ByteArray? {
        if (text.isEmpty() || text.length % 4 == 1) return null
        val out = mutableListOf<Byte>()
        var acc = 0; var bits = 0
        for (c in text) {
            val v = B64.indexOf(c)
            if (v < 0) return null
            acc = (acc shl 6) or v; bits += 6
            if (bits >= 8) {
                bits -= 8
                out += ((acc shr bits) and 0xff).toByte()
            }
        }
        return out.toByteArray()
    }
}

/** Android Keystore side of the anchor. Fail-closed: a software-only
 *  keystore is rejected, consistently with hardware attestation being
 *  enforced for transfers (no-TEE phones are excluded by design). */
object StateAnchorKeystore {
    private fun keyStore(): KeyStore =
        KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    fun anchors(): List<StateAnchorLogic.Anchor> {
        val ks = keyStore()
        return ks.aliases().toList()
            .mapNotNull { StateAnchorLogic.parseAlias(it) }
    }

    /** Security level label of an existing anchor key, or null if the
     *  key is missing or software-backed. */
    fun hardwareLevel(alias: String): String? {
        val ks = keyStore()
        val key = ks.getKey(alias, null) as? SecretKey ?: return null
        return hardwareLevelOf(key)
    }

    private fun hardwareLevelOf(key: SecretKey): String? {
        val info = SecretKeyFactory.getInstance(key.algorithm, "AndroidKeyStore")
            .getKeySpec(key, KeyInfo::class.java) as KeyInfo
        return if (Build.VERSION.SDK_INT >= 31) {
            when (info.securityLevel) {
                KeyProperties.SECURITY_LEVEL_STRONGBOX -> "StrongBox"
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "TEE"
                else -> null // software: not an anchor
            }
        } else {
            @Suppress("DEPRECATION")
            if (info.isInsideSecureHardware) "TEE" else null
        }
    }

    /**
     * Create the anchor key for [counter]/[hashHex] and return its
     * hardware level ("StrongBox" or "TEE"). Idempotent for an
     * existing identical alias (crash retry). Throws with a clear
     * message when no hardware-backed keystore is available: coin
     * operations must then fail closed, never fall back to software.
     */
    fun create(counter: Long, hashHex: String): String {
        val alias = StateAnchorLogic.aliasOf(counter, hashHex)
        hardwareLevel(alias)?.let { return it }
        val ks = keyStore()
        if (ks.containsAlias(alias)) {
            // Exists but not hardware-backed: never trust it.
            ks.deleteEntry(alias)
        }
        if (Build.VERSION.SDK_INT >= 28) {
            try {
                generate(alias, strongBox = true)
                hardwareLevel(alias)?.let { return it }
                ks.deleteEntry(alias)
            } catch (e: StrongBoxUnavailableException) {
                // No StrongBox on this phone: TEE below.
            }
        }
        generate(alias, strongBox = false)
        val level = hardwareLevel(alias)
        if (level == null) {
            try { ks.deleteEntry(alias) } catch (_: Exception) {}
            throw IllegalStateException(
                "hardware-backed keystore (TEE/StrongBox) unavailable " +
                "on this phone: coin operations are blocked, as with " +
                "hardware attestation")
        }
        return level
    }

    private fun generate(alias: String, strongBox: Boolean) {
        val spec = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .apply {
                if (strongBox && Build.VERSION.SDK_INT >= 28)
                    setIsStrongBoxBacked(true)
            }
            .build()
        val gen = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        gen.init(spec)
        gen.generateKey()
    }

    fun delete(alias: String) {
        val ks = keyStore()
        if (ks.containsAlias(alias)) ks.deleteEntry(alias)
    }
}
