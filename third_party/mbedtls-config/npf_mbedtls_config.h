/* NPF minimal TLS client: TLS 1.3 only, X25519 or P-256/P-384 key exchange,
 * AES-GCM, ECDSA certificates (docs/design/security.md 12.2). TLS is
 * camouflage: the signaling authenticates with Noise over WebSocket
 * (security.md 7.1), what https:// brings (the server list's external
 * channels, security.md 7.5; an upgrade's manifest and package) is signed or
 * checked against a signed digest. Certificates are never verified (D5).
 *
 * What it must reach is the platform's own: its servers (Go's crypto/tls,
 * TLS 1.3 only, a P-256 certificate) and the hosts the platform's lists and
 * manifests name. No TLS 1.2 and no RSA (2026-12-07, the device program's
 * size: 29 KB): a server that speaks only TLS 1.2 or shows an RSA
 * certificate is not reached (measured 2026-10-06: Tencent's DoH and Aliyun's
 * OSS were TLS 1.2 only, OSS with an RSA certificate), so a list's sources
 * must be on hosts with TLS 1.3 and an ECDSA certificate. No
 * ChaCha20-Poly1305 (2026-10-16, size: every server here offers AES-GCM). */
#define MBEDTLS_HAVE_ASM
#define MBEDTLS_HAVE_TIME
#define MBEDTLS_PLATFORM_C
/* the entropy where mbedTLS has no getrandom (Android's bionic, musl: it
 * calls it with glibc only): /dev/urandom, not its default /dev/random, which
 * on kernels before 5.6 blocks while the kernel's estimate is low (2026-11-17:
 * a phone on 4.14 waited minutes in the first TLS connection, npf's loop with
 * it: a white console); urandom is the kernel's CSPRNG, what npf_random uses */
#define MBEDTLS_PLATFORM_DEV_RANDOM "/dev/urandom"
#define MBEDTLS_NET_C
#define MBEDTLS_ENTROPY_C
#define MBEDTLS_CTR_DRBG_C
#define MBEDTLS_AES_C
#define MBEDTLS_AES_ROM_TABLES
#define MBEDTLS_AES_FEWER_TABLES
#define MBEDTLS_CIPHER_C
#define MBEDTLS_GCM_C
#define MBEDTLS_MD_C
#define MBEDTLS_SHA256_C
#define MBEDTLS_HKDF_C
#define MBEDTLS_BIGNUM_C
#define MBEDTLS_ECP_C
#define MBEDTLS_ECP_DP_SECP256R1_ENABLED
#define MBEDTLS_ECP_DP_SECP384R1_ENABLED      /* certificate chains of public services */
#define MBEDTLS_ECP_DP_CURVE25519_ENABLED
/* no precomputed base point tables: 7.6 KB of code and 2.3 KB of data less
 * (2026-10-24, -Os device build); costs a few ms per P-256/P-384 signature
 * check, once per TLS handshake */
#define MBEDTLS_ECP_FIXED_POINT_OPTIM 0
#define MBEDTLS_ECDH_C
#define MBEDTLS_ECDSA_C
#define MBEDTLS_ASN1_PARSE_C
#define MBEDTLS_ASN1_WRITE_C
#define MBEDTLS_OID_C
#define MBEDTLS_PK_C
#define MBEDTLS_PK_PARSE_C
#define MBEDTLS_X509_USE_C
#define MBEDTLS_X509_CRT_PARSE_C
#define MBEDTLS_PSA_CRYPTO_C
#define MBEDTLS_SSL_TLS_C
#define MBEDTLS_SSL_CLI_C
#define MBEDTLS_SSL_PROTO_TLS1_3
#define MBEDTLS_SHA384_C
#define MBEDTLS_SHA512_C
#define MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_EPHEMERAL_ENABLED
#define MBEDTLS_SSL_KEEP_PEER_CERTIFICATE
#define MBEDTLS_SSL_SERVER_NAME_INDICATION
#define MBEDTLS_SSL_IN_CONTENT_LEN 16384
#define MBEDTLS_SSL_OUT_CONTENT_LEN 4096
