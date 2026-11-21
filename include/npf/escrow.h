/* The account key: its signing key from a 32-byte seed, the recovery code
 * and the escrow the platform keeps of the seed (device-account.md 0.3, 0.6).
 *
 *   recovery code   12 of the 31 symbols "23456789ABCDEFGHJKMNPQRSTUVWXYZ",
 *                   shown XXXX-XXXX-XXXX; as typed: spaces and '-' dropped,
 *                   upper case (npf_recovery_norm)
 *   k(64)           Argon2id(the 12 characters, salt "npf-recovery-v1" | LE64(account),
 *                   64 MiB, 3 passes, 1 lane) = auth(32) | enc(32)
 *   hash            BLAKE2b-256("npf-recovery-auth-v1" | auth)
 *   blob            nonce(12) | ChaCha20-Poly1305(enc, nonce, AD = LE64(account) |
 *                   LE32(gen) | LE32(kgen), the seed(32)) | tag(16)      60 bytes
 *   eid             BLAKE2b-128(blob)
 *
 * Internal to libnpf. */
#ifndef NPF_ESCROW_H
#define NPF_ESCROW_H

#include <stddef.h>
#include <stdint.h>

#define NPF_RECOVERY_LEN   12           /* the code's symbols */
#define NPF_RECOVERY_SHOWN 15           /* XXXX-XXXX-XXXX and its NUL */
#define NPF_ESCROW_BLOB    60
#define NPF_ARGON2_KIB     65536        /* the constants all sides share: changed only with the salt's version */
#define NPF_ARGON2_PASSES  3

/* the account key of a seed: Ed25519 (monocypher's layout: sk = seed | pub) */
void npf_acct_key(uint8_t sk[64], uint8_t pub[32], const uint8_t seed[32]);

/* a new code, shown (XXXX-XXXX-XXXX) */
void npf_recovery_new(char out[NPF_RECOVERY_SHOWN]);
/* a code as typed to its 12 symbols (NUL-ended): 0, or -1 not a code */
int  npf_recovery_norm(const char *typed, char out[NPF_RECOVERY_LEN + 1]);

/* auth and enc of a code (as typed: normalised here) for account: 0, -1 not
 * a code, -2 no memory for Argon2's 64 MiB. Slow: about a second. */
int  npf_escrow_keys(const char *code, uint64_t account, uint8_t auth[32], uint8_t enc[32]);
void npf_escrow_hash(uint8_t hash[32], const uint8_t auth[32]);
/* seals seed under enc (nonce NULL: a random one) */
void npf_escrow_seal(uint8_t blob[NPF_ESCROW_BLOB], const uint8_t enc[32], const uint8_t seed[32], uint64_t account,
                     uint32_t gen, uint32_t kgen, const uint8_t *nonce);
/* the seed back: 0, or -1 (another code, account or generation, or forged) */
int  npf_escrow_open(uint8_t seed[32], const uint8_t blob[NPF_ESCROW_BLOB], const uint8_t enc[32], uint64_t account,
                     uint32_t gen, uint32_t kgen);
void npf_escrow_eid(uint8_t eid[16], const uint8_t blob[NPF_ESCROW_BLOB]);

#endif
