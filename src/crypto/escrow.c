/* The account key, the recovery code and its escrow (npf/escrow.h). */
#include <stdlib.h>
#include <string.h>

#include "monocypher.h"
#include "monocypher-ed25519.h"
#include "npf/crypto.h"
#include "npf/escrow.h"
#include "npf/platform.h"

static const char alphabet[] = "23456789ABCDEFGHJKMNPQRSTUVWXYZ";

void npf_acct_key(uint8_t sk[64], uint8_t pub[32], const uint8_t seed[32])
{
    uint8_t s[32];
    memcpy(s, seed, 32);
    crypto_ed25519_key_pair(sk, pub, s);    /* (wipes s) */
}

void npf_recovery_new(char out[NPF_RECOVERY_SHOWN])
{
    int i, o = 0;
    for (i = 0; i < NPF_RECOVERY_LEN; i++) {
        uint8_t r;
        do {
            npf_random(&r, 1);
        } while (r >= 248);                 /* 8 * 31: no modulo bias */
        if (i == 4 || i == 8)
            out[o++] = '-';
        out[o++] = alphabet[r % 31];
    }
    out[o] = 0;
}

int npf_recovery_norm(const char *typed, char out[NPF_RECOVERY_LEN + 1])
{
    size_t k = 0;
    for (; *typed; typed++) {
        char ch = *typed;
        if (ch == ' ' || ch == '-' || ch == '\t')
            continue;
        if (ch >= 'a' && ch <= 'z')
            ch = (char)(ch - 'a' + 'A');
        if (k == NPF_RECOVERY_LEN || !strchr(alphabet, ch) || !ch) {
            npf_wipe(out, NPF_RECOVERY_LEN + 1);
            return -1;
        }
        out[k++] = ch;
    }
    out[k] = 0;
    if (k != NPF_RECOVERY_LEN) {
        npf_wipe(out, NPF_RECOVERY_LEN + 1);
        return -1;
    }
    return 0;
}

int npf_escrow_keys(const char *code, uint64_t account, uint8_t auth[32], uint8_t enc[32])
{
    char norm[NPF_RECOVERY_LEN + 1];
    uint8_t salt[15 + 8], k[64];
    void *work;
    crypto_argon2_config cfg = {CRYPTO_ARGON2_ID, NPF_ARGON2_KIB, NPF_ARGON2_PASSES, 1};
    crypto_argon2_inputs in;
    if (npf_recovery_norm(code, norm) < 0)
        return -1;
    if (!(work = malloc((size_t)NPF_ARGON2_KIB * 1024))) {
        npf_wipe(norm, sizeof norm);
        return -2;
    }
    memcpy(salt, "npf-recovery-v1", 15);
    npf_le64(salt + 15, account);
    in.pass = (const uint8_t *)norm;
    in.pass_size = NPF_RECOVERY_LEN;
    in.salt = salt;
    in.salt_size = sizeof salt;
    crypto_argon2(k, sizeof k, work, cfg, in, crypto_argon2_no_extras);
    free(work);                             /* (monocypher wipes its work area) */
    memcpy(auth, k, 32);
    memcpy(enc, k + 32, 32);
    npf_wipe(k, sizeof k);
    npf_wipe(norm, sizeof norm);
    return 0;
}

void npf_escrow_hash(uint8_t hash[32], const uint8_t auth[32])
{
    npf_kdf2(hash, NULL, 0, "npf-recovery-auth-v1", 20, auth, 32);
}

static void escrow_ad(uint8_t ad[16], uint64_t account, uint32_t gen, uint32_t kgen)
{
    npf_le64(ad, account);
    npf_le32(ad + 8, gen);
    npf_le32(ad + 12, kgen);
}

void npf_escrow_seal(uint8_t blob[NPF_ESCROW_BLOB], const uint8_t enc[32], const uint8_t seed[32], uint64_t account,
                     uint32_t gen, uint32_t kgen, const uint8_t *nonce)
{
    uint8_t ad[16];
    if (nonce)
        memcpy(blob, nonce, 12);
    else
        npf_random(blob, 12);
    escrow_ad(ad, account, gen, kgen);
    if (npf_aead_seal(enc, blob, ad, sizeof ad, seed, 32, blob + 12) < 0)
        memset(blob + 12, 0, NPF_ESCROW_BLOB - 12);     /* (OpenSSL failed: never opens) */
}

int npf_escrow_open(uint8_t seed[32], const uint8_t blob[NPF_ESCROW_BLOB], const uint8_t enc[32], uint64_t account,
                    uint32_t gen, uint32_t kgen)
{
    uint8_t ad[16];
    escrow_ad(ad, account, gen, kgen);
    return npf_aead_open(enc, blob, ad, sizeof ad, blob + 12, NPF_ESCROW_BLOB - 12, seed);
}

void npf_escrow_eid(uint8_t eid[16], const uint8_t blob[NPF_ESCROW_BLOB])
{
    crypto_blake2b(eid, 16, blob, NPF_ESCROW_BLOB);
}
