# Vendored tls.zig

Upstream: https://github.com/ianic/tls.zig, commit
`bd22bcb73f423389441a1de80bf031ef1b623cce` ("update to zig 0.17", 2026-10-03),
package hash `tls-0.1.0-ER2e0l6qBgDEYo6RBkVZw5UrxOqtI6-OqLwyFJvEr3RK`.
License: MIT (see `LICENSE`).

anytls-zig carries the following performance patches (all marked
`anytls-zig patch` in the source). None of them changes what goes on the wire
except record packing (records are still valid TLS records, at most 16 KiB of
plaintext each).

1. `src/fast_gcm.zig` (new, shared with ss-zig) + `src/cipher.zig`: AES-128/256-GCM
   for AArch64 Crypto Extensions and x86_64 AES-NI + PCLMULQDQ (VEX-encoded when the
   target has AVX; 256-bit VAES + VPCLMULQDQ when the target has them, e.g.
   `-Dcpu=x86_64_v4`/native on Ice Lake+/Zen 4), used by the TLS 1.2 and 1.3
   AES-GCM cipher suites in place of `std.crypto.aead.aes_gcm`. Bit-identical
   results (unit test compares with std). Selected at runtime
   (`HWCAP_AES|HWCAP_PMULL` / CPUID), so baseline builds are fast too; falls back to
   std everywhere else. ~4.5x faster than std on Neoverse V2, ~4.4x on Xeon 6975P
   (16 KiB records).
6. `src/fast_chacha.zig` (new, shared with ss-zig): ChaCha20-Poly1305 used by the
   TLS 1.2/1.3 ChaCha suites. ChaCha20 keeps the state "vertically" (each state word
   is a vector over 8 blocks on NEON/AVX2, 16 with AVX-512), so the rounds need no
   lane shuffles; Poly1305 is radix 2^44 with 4 blocks per reduction on AArch64 and
   radix 2^64 on x86_64, stitched into the keystream loop. Bit-identical to std
   (unit tests). ~2x std on Neoverse V2, ~1.6x on Xeon 6975P.
7. `src/cipher.zig`: `fast_gcm.KeyCache`: each direction keeps the expanded AES key
   and the GHASH key powers, rebuilt only when the key changes (new keys / TLS 1.3
   KeyUpdate) instead of on every record.
2. `src/cipher.zig`: `cipher_suites.preferred()` / `all_aes_first`: put AES-GCM
   first when it is hardware accelerated at runtime (std's ordering is decided at
   compile time only).
3. `src/connection.zig`: `Connection.writeVecAll(parts)`: gather-write several
   slices as one stream of full-size records, encrypting in place inside the
   output buffer (no intermediate copy) and flushing once at the end.
4. `src/connection.zig`: `Connection.readReady()`: true when the next `read`
   will not block (lets the caller decrypt every record that one `recv`
   brought in, in a single batch).
5. `src/root.zig`: exports `fastAesGcm()`.
