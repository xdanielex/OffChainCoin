package dev.offchaincoin.pqdemo

/** Plain-JVM checks for the v30 signer anchor. Run main(). */
fun main() {
    var checks = 0
    fun check(cond: Boolean, msg: String) {
        checks++; if (!cond) throw AssertionError("FAIL: $msg")
    }
    fun checkThrows(msg: String, block: () -> Unit) {
        checks++
        try { block() } catch (e: Exception) { return }
        throw AssertionError("FAIL (no throw): $msg")
    }
    val pin = SignerAnchor.PINNED_SIGNER_SHA256
    check(pin.length == 64 && pin.all { it in "0123456789abcdef" }, "pin format")
    check(SignerAnchor.isPinned(pin), "pin accepted")
    check(SignerAnchor.isPinned(pin.uppercase().chunked(2).joinToString(":")),
        "colon/uppercase form accepted")
    // Modified app: same package/version, different certificate.
    val other = "829ebcae" + "0".repeat(56)
    check(!SignerAnchor.isPinned(other), "different cert rejected")
    checkThrows("HELLO field different cert") {
        SignerAnchor.requirePinnedHelloField(other) }
    checkThrows("HELLO field empty") { SignerAnchor.requirePinnedHelloField("") }
    checkThrows("HELLO field garbage") {
        SignerAnchor.requirePinnedHelloField("not-a-digest") }
    SignerAnchor.requirePinnedHelloField(pin); checks++
    check(SignerAnchor.digestOf(ByteArray(0)) ==
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "sha256 known vector")
    println("SignerAnchor checks passed: $checks")
}
