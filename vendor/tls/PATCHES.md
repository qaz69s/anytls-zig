# Vendored tls.zig

Upstream: https://github.com/ianic/tls.zig, commit
`bd22bcb73f423389441a1de80bf031ef1b623cce` ("update to zig 0.17", 2026-10-03),
package hash `tls-0.1.0-ER2e0l6qBgDEYo6RBkVZw5UrxOqtI6-OqLwyFJvEr3RK`.
License: MIT (see `LICENSE`).

anytls-zig carries the following performance patches (all marked
`anytls-zig patch` in the source). None of them changes what goes on the wire
except record packing (records are still valid TLS records, at most 16 KiB of
plaintext each).

1. `src/fast_gcm.zig` (new) + `src/cipher.zig`: AES-128/256-GCM for AArch64
   Crypto Extensions, used by the TLS 1.2 and 1.3 AES-GCM cipher suites in place
   of `std.crypto.aead.aes_gcm`. Bit-identical results (unit test compares with
   std). Selected at runtime via `HWCAP_AES|HWCAP_PMULL`, so a baseline AArch64
   build is fast too; falls back to std everywhere else.
   ~4.5x faster than std on Neoverse (16 KiB records).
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
