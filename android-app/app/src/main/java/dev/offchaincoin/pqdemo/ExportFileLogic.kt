package dev.offchaincoin.pqdemo

import java.io.File
import java.io.FileOutputStream

/** v31 export fault safety.
 *
 * A coin export is confirmed ONLY after the destination bytes are
 * read back and match the prepared payload hash. Interruption at any
 * earlier stage leaves the wallet batch reserved/reclaimable; a
 * 0-byte or partial destination is never accepted as success.
 */
object ExportFileLogic {
    enum class Stage {
        BEFORE_TEMP, DURING_TEMP, AFTER_TEMP_FSYNC, AFTER_RENAME,
        BEFORE_DESTINATION, DURING_DESTINATION, AFTER_DESTINATION_WRITE,
        READBACK
    }

    enum class State { RESERVED, PREPARED, WRITTEN_UNVERIFIED, VERIFIED, CONFIRMED, RECLAIMABLE }

    class Interrupted(stage: Stage) : Exception("interrupted at $stage")

    fun sha256Hex(bytes: ByteArray): String =
        java.security.MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { "%02x".format(it) }

    fun verifyPayload(bytes: ByteArray, mode: String) {
        require(bytes.isNotEmpty()) { "export payload is 0 bytes" }
        when (mode) {
            "sealed" -> require(Wallet.isKemSealed(bytes) && bytes.size > 3000) {
                "sealed export malformed or truncated"
            }
            "password" -> require(Wallet.isPasswordSealed(bytes) && bytes.size > 1000) {
                "password export malformed or truncated"
            }
            "proof" -> require(String(bytes, Charsets.UTF_8)
                .contains("offchaincoin-recovery-exempt-proof")) {
                "recovery proof malformed"
            }
            else -> throw IllegalArgumentException("unknown export mode")
        }
    }

    /** Atomic private temp write: tmp -> fsync -> rename -> readback.
     *  A crash can leave tmp or the previous complete file, never a
     *  truncated final file accepted by verifyReadback(). */
    fun atomicWritePrivate(
        file: File,
        bytes: ByteArray,
        mode: String,
        fault: (Stage) -> Unit = {}
    ): String {
        verifyPayload(bytes, mode)
        val expected = sha256Hex(bytes)
        fault(Stage.BEFORE_TEMP)
        val tmp = File(file.parentFile, file.name + ".tmp")
        FileOutputStream(tmp).use { out ->
            val half = bytes.size / 2
            out.write(bytes, 0, half)
            fault(Stage.DURING_TEMP)
            out.write(bytes, half, bytes.size - half)
            out.flush()
            out.fd.sync()
        }
        fault(Stage.AFTER_TEMP_FSYNC)
        if (!tmp.renameTo(file)) {
            // Same-directory rename should work; fallback copy is still
            // verified by readback before caller may confirm anything.
            file.writeBytes(tmp.readBytes())
            tmp.delete()
        }
        fault(Stage.AFTER_RENAME)
        val back = file.readBytes()
        verifyReadback(bytes, back, mode)
        return expected
    }

    fun verifyReadback(expected: ByteArray, actual: ByteArray?, mode: String) {
        require(actual != null && actual.isNotEmpty()) {
            "destination file is empty (0 bytes); export NOT confirmed"
        }
        require(actual.size == expected.size) {
            "destination size ${actual.size} != prepared ${expected.size}; export NOT confirmed"
        }
        require(sha256Hex(actual) == sha256Hex(expected)) {
            "destination hash mismatch; export NOT confirmed"
        }
        verifyPayload(actual, mode)
    }

    /** Pure state machine used by fault-injection tests. Confirm is
     *  reachable only from VERIFIED; every interruption before that
     *  leaves RECLAIMABLE (reserved in wallet, never spendable). */
    fun runExport(
        payload: ByteArray,
        mode: String,
        writeDestination: (ByteArray) -> ByteArray?,
        fault: (Stage) -> Unit = {}
    ): State {
        var state = State.RESERVED
        return try {
            verifyPayload(payload, mode)
            fault(Stage.BEFORE_TEMP)
            fault(Stage.DURING_TEMP)
            fault(Stage.AFTER_TEMP_FSYNC)
            fault(Stage.AFTER_RENAME)
            state = State.PREPARED
            fault(Stage.BEFORE_DESTINATION)
            state = State.WRITTEN_UNVERIFIED
            fault(Stage.DURING_DESTINATION)
            val readback = writeDestination(payload)
            fault(Stage.AFTER_DESTINATION_WRITE)
            fault(Stage.READBACK)
            verifyReadback(payload, readback, mode)
            state = State.VERIFIED
            state = State.CONFIRMED
            state
        } catch (e: Exception) {
            if (state == State.CONFIRMED) throw e
            State.RECLAIMABLE
        }
    }

    /** Operator recovery tool: visible only in debug builds.
     *  Release UI must not expose exempt-proof export. */
    fun recoveryProofExportVisible(isDebugBuild: Boolean): Boolean =
        isDebugBuild

    fun recoveryProofJson(
        valid: List<Coin>,
        paymentFingerprint: String?,
        versionCode: Int
    ): ByteArray {
        val coins = valid.sortedBy { it.id }.joinToString(",") { coin ->
            "{\"id\":${coin.id},\"fingerprint\":\"" +
                Crypto.sha512Hex(coin.seedHex.toByteArray()) + "\"}"
        }
        return ("{\"type\":\"offchaincoin-recovery-exempt-proof\",\"version\":1," +
            "\"app_version_code\":$versionCode,\"count\":${valid.size}," +
            "\"payment_key_fingerprint\":\"${paymentFingerprint ?: ""}\"," +
            "\"coins\":[$coins]}\n").toByteArray(Charsets.UTF_8)
    }
}
