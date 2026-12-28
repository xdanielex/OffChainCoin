package dev.offchaincoin.pqdemo

import java.io.File
import java.nio.file.Files

/** Fault-injection tests: interruption at every export stage must
 *  leave reclaimable reserved state, never confirmed/0-byte success. */
object ExportFileLogicTest {
    @JvmStatic fun main(args: Array<String>) {
        val payload = ("OCCPQKEM1" + "aa67ad6c92270442" +
            "x".repeat(4000)).toByteArray()
        var checks = 0
        fun check(cond: Boolean, msg: String) {
            check(cond) { msg }; checks++
        }
        // Destination faults: 0-byte, partial, corrupted, missing.
        for (bad in listOf<ByteArray?>(null, ByteArray(0),
                payload.copyOf(100), payload.clone().also { it[100] = 0 })) {
            val state = ExportFileLogic.runExport(payload, "sealed", { bad })
            check(state == ExportFileLogic.State.RECLAIMABLE,
                "bad destination must be reclaimable, not confirmed")
        }
        // Interruption at each stage.
        for (stage in ExportFileLogic.Stage.values()) {
            val state = ExportFileLogic.runExport(payload, "sealed",
                { it }) { at ->
                if (at == stage) throw ExportFileLogic.Interrupted(at)
            }
            check(state == ExportFileLogic.State.RECLAIMABLE,
                "interruption $stage must be reclaimable")
        }
        // Clean run confirms only after verified readback.
        check(ExportFileLogic.runExport(payload, "sealed", { it }) ==
            ExportFileLogic.State.CONFIRMED, "clean export confirms")
        // Atomic private temp: fault during temp leaves no accepted
        // final file; fault after rename leaves complete verified file.
        val dir = Files.createTempDirectory("occ-export-test").toFile()
        try {
            val target = File(dir, "pending-export.bin")
            try {
                ExportFileLogic.atomicWritePrivate(target, payload, "sealed") { stage ->
                    if (stage == ExportFileLogic.Stage.DURING_TEMP)
                        throw ExportFileLogic.Interrupted(stage)
                }
                check(false, "during-temp fault must throw")
            } catch (e: ExportFileLogic.Interrupted) {
                check(!target.exists() || target.length() == 0L ||
                    runCatching {
                        ExportFileLogic.verifyReadback(payload, target.readBytes(), "sealed")
                    }.isFailure, "partial temp must not be accepted")
            }
            try {
                ExportFileLogic.atomicWritePrivate(target, payload, "sealed") { stage ->
                    if (stage == ExportFileLogic.Stage.AFTER_RENAME)
                        throw ExportFileLogic.Interrupted(stage)
                }
                check(false, "after-rename fault must throw")
            } catch (e: ExportFileLogic.Interrupted) {
                ExportFileLogic.verifyReadback(payload, target.readBytes(), "sealed")
                check(target.length() == payload.size.toLong(),
                    "after-rename file is complete, retry can save it")
            }
            // 0-byte payload itself is rejected before reservation confirm.
            check(runCatching {
                ExportFileLogic.verifyPayload(ByteArray(0), "sealed")
            }.isFailure, "0-byte payload rejected")
            // Recovery proof contains ids/fingerprints, no seeds.
            val proof = ExportFileLogic.recoveryProofJson(
                listOf(Coin(7, "a".repeat(64)), Coin(3, "b".repeat(64))),
                "aa67ad6c92270442", 32)
            val text = String(proof)
            check(text.contains("\"count\":2") && text.contains("\"id\":3"),
                "proof count/ids")
            check(!text.contains("a".repeat(64)) && !text.contains("b".repeat(64)),
                "proof must not contain seeds")
            ExportFileLogic.verifyPayload(proof, "proof")
            check(ExportFileLogic.recoveryProofExportVisible(true),
                "debug build keeps operator recovery proof export")
            check(!ExportFileLogic.recoveryProofExportVisible(false),
                "release build hides recovery proof export")
        } finally {
            dir.deleteRecursively()
        }
        println("ExportFileLogic fault-injection checks passed: $checks")
    }
}
