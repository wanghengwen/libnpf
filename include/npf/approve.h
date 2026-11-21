/* The approval channel (device-account.md 0.4): the primary P and a new
 * terminal T, through the platform (terminal_msg), confirm the six digits T
 * shows with CPace (P the initiator, the digits its password), then talk
 * under two keys of its ISK. CPace confirms nothing by itself: message 2
 * decrypting tells P that T knows the digits and that neither dh_pub nor
 * req was swapped; P signs nothing before that.
 *
 *   sid       = BLAKE2b-256("npf-approve-v1" | LE64(account) | P dh_pub | T dh_pub | req)
 *   k_t | k_p = BLAKE2b-512(key = ISK, "npf-approve-keys-v1")
 *   AEAD      ChaCha20-Poly1305, nonce = 4 zero bytes | LE64(seq), AD = sid | Ya | Yb | seq(1)
 *
 * A message (terminal_msg's data, base64url): seq(1) | body (device-account.md 0.12)
 *   seq  way     body                                                        bytes
 *   1    P -> T  Ya(32)                                                      33
 *   2    T -> P  Yb(32) | seal(k_t, T's stand-by account public key(32))     81
 *   3    P -> T  seal(k_p, type(1) | gen(4) | kgen(4) | apk(32) | cred(113)) 171
 *   4    T -> P  seal(k_t, empty)                                            17
 * (req is in the sid: a message of another record does not open.)
 * type 1: cred is T's tcert (an approval); 2: the succ for the stand-by key
 * of message 2 (a transfer of the primary role). Each key seals each seq
 * once; a resend is the same bytes.
 *
 * Pure: the caller carries the messages, keeps the times and the counts of
 * failures. Internal to libnpf. */
#ifndef NPF_APPROVE_H
#define NPF_APPROVE_H

#include <stddef.h>
#include <stdint.h>

#include "npf/cert.h"
#include "npf/cpace.h"

#define NPF_APPROVE_MSG_MAX  (1 + 1 + 8 + 32 + NPF_ACCT_CRED_LEN + 16)
#define NPF_APPROVE_DIGITS   6

enum { NPF_APPROVE_P = 1, NPF_APPROVE_T = 2 };
enum { NPF_APPROVE_TCERT = 1, NPF_APPROVE_SUCC = 2 };

typedef struct npf_approve {
    int       role;
    int       next;                 /* the seq this side waits for; 0: over (done or failed) */
    uint64_t  account;
    uint8_t   req[16];
    uint8_t   sid[32];
    uint8_t   ya[32], yb[32];
    uint8_t   kt[32], kp[32];
    npf_cpace cp;                   /* P: until message 2 */
    uint8_t   standby[32];          /* T: the stand-by key it sent; P: T's, once message 2 opened */
    int       sealed3;              /* P: message 3 made (k_p seals seq 3 once) */
} npf_approve;

/* message 3's content */
typedef struct npf_approve_grant {
    int      type;                  /* NPF_APPROVE_TCERT / _SUCC */
    uint32_t gen, kgen;
    uint8_t  apk[32];
    uint8_t  cred[NPF_ACCT_CRED_LEN];
} npf_approve_grant;

void npf_approve_sid(uint8_t sid[32], uint64_t account, const uint8_t p_dh[32], const uint8_t t_dh[32],
                     const uint8_t req[16]);
/* a message's seq (1..4) when its length is that seq's, else 0 */
int  npf_approve_seq(const uint8_t *msg, size_t len);
/* six decimal digits? */
int  npf_approve_digits_ok(const char *digits);
/* six random digits */
void npf_approve_digits_new(char out[NPF_APPROVE_DIGITS + 1]);

/* P: message 1 into out (*outlen). y: CPace's scalar, NULL random (tests fix it). 0, -1 bad input */
int  npf_approve_p_start(npf_approve *a, const char *digits, uint64_t account, const uint8_t p_dh[32],
                         const uint8_t t_dh[32], const uint8_t req[16], const uint8_t *y, uint8_t *out,
                         size_t *outlen);
/* T: message 1 (in) answered with message 2 (out), carrying standby. 0, -1 not message 1 of req, bad */
int  npf_approve_t_answer(npf_approve *a, const char *digits, uint64_t account, const uint8_t p_dh[32],
                          const uint8_t t_dh[32], const uint8_t req[16], const uint8_t standby[32], const uint8_t *y,
                          const uint8_t *in, size_t inlen, uint8_t *out, size_t *outlen);
/* P: message 2. 0: T knows the digits (a->standby is its key); -1: not (the run is over) */
int  npf_approve_p_open2(npf_approve *a, const uint8_t *in, size_t len);
/* P: message 3 with g; only after npf_approve_p_open2 succeeded, else -1 */
int  npf_approve_p_seal3(npf_approve *a, const npf_approve_grant *g, uint8_t *out, size_t *outlen);
/* T: message 3 into g and message 4 into out: 0, or -1 (not from the one that knew the digits; the run goes on) */
int  npf_approve_t_open3(npf_approve *a, const uint8_t *in, size_t len, npf_approve_grant *g, uint8_t *out,
                         size_t *outlen);
/* P: message 4: 0, or -1 */
int  npf_approve_p_open4(npf_approve *a, const uint8_t *in, size_t len);
void npf_approve_wipe(npf_approve *a);

#endif
