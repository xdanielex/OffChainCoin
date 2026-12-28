package dev.offchaincoin.pqdemo

import java.util.Base64

/** Plain-JVM checks for Bluetooth hardware attestation (v35 diagnostic,
v37 enforced).
 *  Synthetic openssl chain (root CA + leaf with KeyDescription
 *  extension: TEE level, challenge 0..31, pinned package/signer),
 *  same shape as server/tests/test_attest.py. Real phones chain to
 *  Google's roots; here the synthetic root fingerprint is passed as
 *  the pin set. Run main(). */
fun main() {
    var checks = 0
    fun check(cond: Boolean, msg: String) {
        checks++; if (!cond) throw AssertionError("FAIL: $msg")
    }
    fun b64(s: String): ByteArray = Base64.getDecoder().decode(s)
    val leaf = b64(
        "MIICBjCCAaygAwIBAgIUMkQKRI5xO93Nz6o7Vw4qCXOjzEcwCgYIKoZIzj0EAwIwFDESMBAGA1UE" +
        "AwwJVGVzdCBSb290MB4XDTI2MTIyNDA5MTUwNFoXDTI2MTIyNjA5MTUwNFowFzEVMBMGA1UEAwwM" +
        "QXR0ZXN0ZWQgS2V5MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEaFNQ5iYDEaKPR4gJhm9JnVQn" +
        "HV6gelD8Lkph0FSoX0NJ9W3f4dSdX8pw5H8dgEidDGWrtIKxGeRjRj0bjjtxYqOB2DCB1TCBkgYK" +
        "KwYBBAHWeQIBEQSBgzCBgAIBBAIBAQIBBAIBAQQgAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBka" +
        "GxwdHh8EADAAMEy/hUVIBEYwRDEeMBwEF2Rldi5vZmZjaGFpbmNvaW4ucHFkZW1vAgEeMSIEIGU8" +
        "IshmiYBbMKJVzgWMhLezOeNNMyZHXc8KnY/U2mC2MB0GA1UdDgQWBBSyOgS8bwDyDpGiGsBcHorh" +
        "utxhzzAfBgNVHSMEGDAWgBR3ZgHWsPsfqQ1sV795VQQipbTI+zAKBggqhkjOPQQDAgNIADBFAiEA" +
        "+q3u0lsjtfWUatWBtnW9bPWxGOA9gwYnjKioOpLZpV4CIB0sxYP67kGpHgdA+ViOShfm5bYb5p4X" +
        "UNmNDS2zlpNF")
    val root = b64(
        "MIIBfTCCASOgAwIBAgIUOn/pm9Jb91YaUdGynDiQ4NhrPLwwCgYIKoZIzj0EAwIwFDESMBAGA1UE" +
        "AwwJVGVzdCBSb290MB4XDTI2MTIyNDA5MTUwNFoXDTI2MTIyNjA5MTUwNFowFDESMBAGA1UEAwwJ" +
        "VGVzdCBSb290MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEcKErFCN501fkGwdS2pHQtru/bQE9" +
        "6OBsF5GM+Bo9XZUIa/Q/PE8RmqmAcpjV1To+ObCRfYt3md3Iy9JEPahPpKNTMFEwHQYDVR0OBBYE" +
        "FHdmAdaw+x+pDWxXv3lVBCKltMj7MB8GA1UdIwQYMBaAFHdmAdaw+x+pDWxXv3lVBCKltMj7MA8G" +
        "A1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIgayLJ2NyEcXwoYSpk7OYx8XE93V7BqtsD" +
        "7uxeIUFET1QCIQCxDo6mAO6zqeSixATiPM3e4Z7XQ53BPCL1k2hbVDy8jg==")
    val rootFp = "c01ddbb985ffd923ef8c4eefa723f11a7756705e6983d7bac2d72532324d4ec8"
    val sig = b64("MEUCIQDmfunmZIinv3mSjipoK5i1HKz6BXprLwgHWbnAMvsQOwIgdwtmMV/nuURj7mFhNsolLd9JD2V1GEhrQGwfQA0QtLs=")
    val leafSw = b64(
        "MIICBjCCAaygAwIBAgIUMkQKRI5xO93Nz6o7Vw4qCXOjzEgwCgYIKoZIzj0EAwIwFDESMBAGA1UE" +
        "AwwJVGVzdCBSb290MB4XDTI2MTIyNDA5MTUwNFoXDTI2MTIyNjA5MTUwNFowFzEVMBMGA1UEAwwM" +
        "QXR0ZXN0ZWQgS2V5MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEkR4N9zmQPFRiCnP7z9pI/QSR" +
        "m00k6ZGeZB4GwyX//PxEGOskQ24NaMu2keH4UFQpTTQjCjBx8NEslLKl+rcSgaOB2DCB1TCBkgYK" +
        "KwYBBAHWeQIBEQSBgzCBgAIBBAIBAAIBBAIBAAQgAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBka" +
        "GxwdHh8EADAAMEy/hUVIBEYwRDEeMBwEF2Rldi5vZmZjaGFpbmNvaW4ucHFkZW1vAgEeMSIEIGU8" +
        "IshmiYBbMKJVzgWMhLezOeNNMyZHXc8KnY/U2mC2MB0GA1UdDgQWBBT06XL6sm/SgSe3lI5hoL/B" +
        "Mxm9ZTAfBgNVHSMEGDAWgBSdvH3rDy7vjXQjHl17w0GjUqwSiDAKBggqhkjOPQQDAgNIADBFAiAQ" +
        "hPE6E+ACDXNufiCSo3en16afRHhOsHpsiLyMf9YEgAIhAJj/O0In918h+CD8D48DQxgRPCPSrbPh" +
        "sXZ6aljwvAQU")
    val root2 = b64(
        "MIIBfDCCASOgAwIBAgIUYwh47G8caFkPXOKset2n7SMUHmAwCgYIKoZIzj0EAwIwFDESMBAGA1UE" +
        "AwwJVGVzdCBSb290MB4XDTI2MTIyNDA5MTUwNFoXDTI2MTIyNjA5MTUwNFowFDESMBAGA1UEAwwJ" +
        "VGVzdCBSb290MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEbCsVqYzAGUEfLo97hncaIGrteI4u" +
        "+B5241CgMRHNM5D9xWHB+c/ZR2gu2+ps5xM4znz4Kt7MJ2gtAYydzynkz6NTMFEwHQYDVR0OBBYE" +
        "FJ28fesPLu+NdCMeXXvDQaNSrBKIMB8GA1UdIwQYMBaAFJ28fesPLu+NdCMeXXvDQaNSrBKIMA8G" +
        "A1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDRwAwRAIgWCUlPbGsONQlwI5NVLMgW7exOrghVxpz" +
        "KDjVZTLs/6sCICVwUGK1BCPexB6J9aKGUstAgfiyNlGg9T/ogYzz7kkA")
    val root2Fp = "6a66b85df6b446254293457d46132b74d72535bfafb6d5059590763a9d819db4"
    val challenge = ByteArray(32) { it.toByte() }
    val transcript = BtAttestation.transcript("test-session", "sender",
        "aaaa", "bbbb", challenge, "helloA", "helloB")
    val pins = setOf(rootFp, root2Fp)

    // Accept: valid chain, challenge, package/signer, TEE, leaf sig.
    val ok = BtAttestation.verifyPayload(
        BtAttestation.encodeOk(listOf(leaf, root), sig),
        challenge, transcript, pins)
    check(ok.state == BtAttestation.State.VERIFIED, "synthetic chain verified: $ok")
    check(ok.level == 1 && ok.rootFp == rootFp, "level/root reported")

    // Wrong challenge (replay into another session).
    val badCh = BtAttestation.verifyPayload(
        BtAttestation.encodeOk(listOf(leaf, root), sig),
        ByteArray(32) { 9 }, transcript, pins)
    check(badCh.state == BtAttestation.State.FAILED, "wrong challenge rejected")

    // Wrong transcript (evidence swapped role/session): leaf sig fails.
    val otherTranscript = BtAttestation.transcript("test-session", "receiver",
        "bbbb", "aaaa", challenge, "helloB", "helloA")
    val badTr = BtAttestation.verifyPayload(
        BtAttestation.encodeOk(listOf(leaf, root), sig),
        challenge, otherTranscript, pins)
    check(badTr.state == BtAttestation.State.FAILED, "wrong transcript rejected")

    // Software-level attestation rejected.
    val sw = BtAttestation.verifyPayload(
        BtAttestation.encodeOk(listOf(leafSw, root2), sig),
        challenge, transcript, pins)
    check(sw.state == BtAttestation.State.FAILED &&
        sw.detail.contains("software"), "software level rejected: $sw")

    // Unpinned root (patched app with own CA) rejected, fp reported.
    val unpinned = BtAttestation.verifyPayload(
        BtAttestation.encodeOk(listOf(leaf, root), sig),
        challenge, transcript, BtAttestation.GOOGLE_ROOT_SHA256)
    check(unpinned.state == BtAttestation.State.FAILED &&
        unpinned.detail.contains(rootFp), "unpinned root rejected with fp")

    // Tampered leaf certificate rejected.
    val tampered = leaf.copyOf(); tampered[tampered.size - 5] =
        (tampered[tampered.size - 5].toInt() xor 1).toByte()
    val tamp = BtAttestation.verifyPayload(
        BtAttestation.encodeOk(listOf(tampered, root), sig),
        challenge, transcript, pins)
    check(tamp.state == BtAttestation.State.FAILED, "tampered leaf rejected")

    // Unavailable payload is explicit, not a failure.
    val un = BtAttestation.verifyPayload(
        BtAttestation.encodeUnavailable("no TEE"), challenge, transcript, pins)
    check(un.state == BtAttestation.State.UNAVAILABLE, "unavailable explicit")

    // Garbage payload fails closed in verification (enforcement
    // policy is in Protocol, not here).
    check(BtAttestation.verifyPayload(byteArrayOf(0, 9), challenge, transcript, pins)
        .state == BtAttestation.State.FAILED, "garbage rejected")
    check(BtAttestation.ENFORCE, "v37 policy: BT attestation enforced")
    // Enforced status wording: unavailable/failed peer is rejected
    // before AUTH and no coins move (Protocol throws before batch;
    // sender reservation is pre-transmission and released by caller).
    check(un.summary("Peer").contains("rejected before AUTH") &&
        un.summary("Peer").contains("no coins moved"),
        "unavailable summary states rejection: ${un.summary("Peer")}")
    check(sw.summary("Peer").contains("rejected before AUTH"),
        "software summary states rejection")
    check(unpinned.summary("Peer").contains("rejected before AUTH"),
        "unpinned-root summary states rejection")
    check(ok.summary("Peer").contains("verified") &&
        !ok.summary("Peer").contains("rejected"),
        "verified summary has no rejection")
    check(BtAttestation.GOOGLE_ROOT_SHA256 == setOf("cedb1cb6dc896ae5ec797348bce9286753c2b38ee71ce0fbe34a9a1248800dfc", "6d9db4ce6c5c0b293166d08986e05774a8776ceb525d9e4329520de12ba4bcc0"), "official Google root pins exact")
    println("BtAttestation checks passed: $checks")
}
