# Native primitive sources — not published here

The node and the Android app link a native library implementing
Structured-Lattice-Sign and the loop KEM behind the stable C API in
`../../include/offchaincoin_pq.h`. Those implementation sources are
withheld from this repository pending external audit and disclosure
decisions by the author. This showcase ships the compiled, stripped
libraries under `../../native/` (with SHA-256 sums); the node
installer uses the prebuilt Linux x86_64 library when no native
sources are present. The primitives are unaudited.
