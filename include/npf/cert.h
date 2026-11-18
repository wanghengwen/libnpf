/* NPF certificates and the signed server list (security.md 3.2, 7.5).
 *
 *   cert = ver(1)=1 | type(1) | issuer_key_id(4) | serial(8) | subject(8)
 *        | not_before(4) | not_after(4) | ext_len(2) | ext | sign_pub(32) | dh_pub(32) | sig(64)
 *   sig  = Ed25519(issuer, "npf-cert-v1" | everything before sig)
 *   issuer_key_id = BLAKE2b-256(issuer sign_pub)[0..3]
 *
 * The C side only parses and verifies; the platform signs. Internal to
 * libnpf; in include/npf because npf's upgrade module verifies its signed
 * manifest with npf_signed_verify. Pointers into a parsed buffer are valid
 * while that buffer lives. */
#ifndef NPF_CERT_H
#define NPF_CERT_H

#include <stddef.h>
#include <stdint.h>

enum {
    NPF_CERT_INTERMEDIATE = 1,
    NPF_CERT_MODEL = 2,             /* a model credential, signed by its vendor's certificate */
    NPF_CERT_NODE = 3,
    NPF_CERT_CLIENT = 5,
    NPF_CERT_VENDOR = 6,            /* a vendor, signed by NPF's vendor issuer */
};

#define NPF_PERM_SERVERLIST (1u << 8)
#define NPF_PERM_GRANT      (1u << 9)
#define NPF_PERM_UPDATE     (1u << 10)
#define NPF_CERT_MAX        512

typedef struct npf_cert {
    int      type;
    uint32_t issuer_key;
    uint64_t serial;
    uint64_t subject;
    uint32_t not_before, not_after;
    uint32_t key_gen, vendor, product;
    uint64_t account;
    uint16_t perms;
    int      hosted;
    uint8_t  sign_pub[32];
    uint8_t  dh_pub[32];
    uint8_t  sig[64];
    const uint8_t *raw;             /* the whole certificate, in the parsed buffer */
    size_t   raw_len;
} npf_cert;

/* Parses one certificate at the start of buf; no signature or validity
 * check. Unknown extensions are skipped; a known one of the wrong length
 * fails. The bytes it takes, or -1. */
int npf_cert_parse(const uint8_t *buf, size_t len, npf_cert *c);

/* Parses and verifies buf, exactly "inter | leaf": inter is an
 * intermediate signed by one of the roots whose perms include the bit
 * 1 << leaf->type, leaf is signed by inter, and both are valid at now
 * (Unix s; 0 skips the validity periods). The caller checks the leaf's
 * type and subject. 0 or -1. */
int npf_cert_chain_parse(const uint8_t (*roots)[32], int nroots, const uint8_t *buf, size_t len,
                         npf_cert *inter, npf_cert *leaf, int64_t now);

/* Verifies a signed blob: the server list (perm NPF_PERM_SERVERLIST) or an
 * update manifest (NPF_PERM_UPDATE), each signed under its own domain by
 * an intermediate that has perm and is signed by one of the roots. 0 with
 * *payload (JSON) pointing into blob, or -1 (any other perm too). Validity
 * periods are not checked: an expired list stays usable (D15). */
int npf_signed_verify(const uint8_t (*roots)[32], int nroots, unsigned perm, const uint8_t *blob, size_t len,
                      const uint8_t **payload, size_t *payload_len);

/* A credential the platform signs for a caller's key (security.md 8.2, 8.4):
 *   ver(1)=2 | kind(1) | number(8) | caller_dh(32) | account(8) | gen(4) | issued(4) | expires(4)
 *   | tlen(2) | targets | issuer_key_id(4) | sig(64)
 *   sig = Ed25519(intermediate, the kind's domain | everything before sig)
 * gen: the account's trust version. By kind:
 *   1 account   "npf-grant-v1"         targets empty: the account may call number (auth grant)
 *   2 hosted    "npf-grant-hosted-v1"  target = host_len(1) | host | port(2): a hosted client's
 *   3 identity  "npf-grant-ident-v1"   targets empty: "this key stands for the account now", shown
 *                                      in a pairing (auth pake); by itself it admits nobody
 *   4 verify    "npf-grant-verify-v1"  targets: the platform's challenge (16 bytes): a terminal
 *                                      proving it knows number's password; the device only signs
 *                                      its statement (npf_terminal_statement) */
enum { NPF_GRANT_ACCOUNT = 1, NPF_GRANT_HOSTED = 2, NPF_GRANT_IDENT = 3, NPF_GRANT_VERIFY = 4 };
#define NPF_GRANT_MAX 512               /* a credential's bytes at most */

typedef struct npf_grant {
    int      kind;
    uint64_t number;
    uint8_t  caller_dh[32];
    uint64_t account;
    uint32_t gen;
    uint32_t issued, expires;
    const uint8_t *targets;         /* in the parsed buffer */
    size_t   tlen;
} npf_grant;

/* Parses a credential and checks its format (a kind 1..4; a hosted one's
 * target list, a verify one's 16 bytes, none for the others), its issuer
 * key id and its signature by issuer_pub under the kind's domain. It does
 * not check which kind, number, caller_dh, account or expiry: the caller
 * does. 0 or -1. */
int npf_grant_verify(const uint8_t *b, size_t len, const uint8_t issuer_pub[32], npf_grant *g);
/* 1 when host (compared byte for byte) and port are in g's target list. */
int npf_grant_target_allowed(const npf_grant *g, const char *host, uint16_t port);

/* A device's statement that a terminal showed it its password (security.md 8.2):
 *   ver(1)=1 | number(8) | account(8) | gen(4) | caller_dh(32) | challenge(16) | time(4) | sig(64)
 *   sig = Ed25519(the device's identity signing key, "npf-terminal-v1" | everything before sig)
 * Written into out (NPF_STATEMENT_LEN bytes), signed with sign_sk. */
#define NPF_STATEMENT_LEN 137
void npf_terminal_statement(uint8_t out[NPF_STATEMENT_LEN], const uint8_t sign_sk[64], uint64_t number,
                            const npf_grant *g, uint32_t time_s);

/* Writes the message a node signs to accept an owner (security.md 8.2)
 * and returns its length, 60. */
size_t npf_bind_proof_msg(uint8_t out[64], uint64_t number, uint32_t key_gen, uint64_t account,
                          const uint8_t op[16], const uint8_t challenge[16], int64_t expires);

#endif
