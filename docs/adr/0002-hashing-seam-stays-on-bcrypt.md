# The lists hashing seam stays on Windows' BCrypt

Sniffer hashes downloaded lists through the `Hasher` seam, answered by BCrypt, Windows' own API, and not by a hashing crate, since `AGENTS.md` forbids third-party code where Windows has a native API.
Only the test adapters changed: `KnownDigests` answers real SHA-256 digests of four fixed inputs, one from FIPS 180-2's published test vector and three computed with `shasum -a 256`, and the old XOR "digest" that never checked a real SHA-256 is gone.

Evidence: a Windows test, `answers_every_digest_the_test_adapter_knows`, checks every digest in `KnownDigests` against BCrypt, and an input outside the table ends the test (`ta-shared-fakes-log.md`, [testing.md](../development/testing.md)).
A hashing crate would need no seam and no Windows-only test, which is the alternative this decision declines.
