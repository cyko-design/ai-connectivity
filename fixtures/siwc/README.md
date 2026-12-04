# Synthetic-only OAuth signing material

These freshly generated RSA fixture keys are public test assets, deliberately committed for reproducible local tests. They are not credentials for any user, provider or service. The private key signs synthetic ID tokens only inside the native fixture runner; the pinned public key verifies them with issuer `https://siwc-fixture.invalid`. Never use these keys or trust rules for real authentication. Nothing here is sent to the renderer, logs or any server.

Generated with OpenSSL RSA 2048 and unencrypted PKCS#8 DER / PKCS#1 public DER. No existing key or credential was read. No actual provider token is a fixture. Real OpenAI ID tokens require OpenAI discovery/JWKS and a separately reviewed verifier; they cannot authenticate through this fixture runner.


The offline JWKS batch adds a second freshly generated RSA 2048 fixture key (`SYNTHETIC-ROTATED-*`). Public `n` values were exported from these fixture public DER keys with OpenSSL; both use exponent 65537 (`AQAB`). `jwks-initial.json` contains `synthetic-only`, `jwks-overlap.json` contains both old and new `synthetic-rotated`, and `jwks-rotated.json` contains only the replacement. All are local public test assets; no OpenAI JWKS was retrieved. Tests use the rotated private fixture; normal runtime starts from the compiled initial public JWKS. Offline replacement is native-only, in-memory and is not a persisted provider-key cache.
