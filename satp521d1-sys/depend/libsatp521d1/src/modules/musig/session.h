/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SATP_MODULE_MUSIG_SESSION_H
#define SATP_MODULE_MUSIG_SESSION_H

typedef struct {
    unsigned char fin_nonce[SATP_L];
    secp256k1_scalar noncecoef;
    secp256k1_scalar challenge;
    secp256k1_scalar s_part;
} satp_musig_session_internal;

static int satp_musig_session_load(const SATP_CONTEXT *ctx, satp_musig_session_internal *session_i, const SATP_MUSIG_SESSION *session);

#endif /* SATP_MODULE_MUSIG_SESSION_H */
