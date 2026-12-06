/* libnpf without sessions of its own to other nodes (NPF_PEERS=OFF: a
 * device that is only called): nobody logs in to an account on it, and
 * session.c is not in the build. What the rest of src/api calls of it,
 * with nobody ever logged in. Stubs: their parameters go unused. */
#include <string.h>

#include "api_internal.h"

#pragma GCC diagnostic ignored "-Wunused-parameter"

static int not_built(npf_out *err)
{
    npf_out_printf(err, "account logins are not in this build (NPF_PEERS=OFF)\n");
    return NPF_EUNAVAIL;
}

void npf_login_load(npf_t *n) {}
void npf_login_free(npf_t *n) {}
int  npf_login_save(npf_t *n) { return 0; }
int  npf_login_unsaved(npf_t *n) { return 0; }
void npf_login_word(npf_t *n) {}
void npf_login_online(npf_t *n) {}
void npf_login_finish(npf_t *n) {}
void npf_login_grant_gen(npf_t *n, uint32_t gen, uint32_t kgen) {}

void npf_login_status(npf_t *n, npf_out *o)
{
    npf_out_kstr(o, "approved", NULL);
    npf_out_kstr(o, "account_session", NULL);
}

int npf_login_request(npf_t *n, const char *type, const char *data, npf_reply_cb cb, void *user, npf_out *err)
{
    return not_built(err);
}

int npf_login_logout(npf_t *n, npf_reply_cb cb, void *user, npf_out *err)
{
    return not_built(err);
}

uint64_t npf_account_local(npf_t *n) { return 0; }
const npf_acct_sess *npf_account_session(npf_t *n) { return NULL; }
int npf_account_session_take(npf_t *n, const npf_json *j, int d) { return -1; }
int npf_account_cred_set(npf_t *n, const npf_account_cred *cred) { return -1; }
int npf_user_approved(npf_t *n) { return -1; }

int npf_user_term_key(npf_t *n, uint32_t *gen, uint32_t *kgen, uint8_t apk[32])
{
    *gen = *kgen = 0;
    memset(apk, 0, 32);
    return -1;
}
