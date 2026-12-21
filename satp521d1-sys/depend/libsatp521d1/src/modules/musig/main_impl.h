/**********************************************************************
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#ifndef SATP_MODULE_MUSIG_MAIN_H
#define SATP_MODULE_MUSIG_MAIN_H

#ifndef ENABLE_MODULE_EXTRAKEYS
# error "musig module requires ENABLE_MODULE_EXTRAKEYS"
#endif

#ifndef ENABLE_MODULE_SCHNORRSIG
# error "musig module requires ENABLE_MODULE_SCHNORRSIG"
#endif

#if SATP_CURVE == 521
#include "../../../include/satp521d1_musig.h"
#define SATP_MUSIG_KEYAGG_CACHE satp521d1_musig_keyagg_cache
#define SATP_MUSIG_SECNONCE satp521d1_musig_secnonce
#define SATP_MUSIG_PUBNONCE satp521d1_musig_pubnonce
#define SATP_MUSIG_AGGNONCE satp521d1_musig_aggnonce
#define SATP_MUSIG_SESSION satp521d1_musig_session
#define SATP_MUSIG_PARTIAL_SIG satp521d1_musig_partial_sig
#define SATP_MUSIG_MAGIC_PREFIX_0 0x52
#define SATP_MUSIG_MAGIC_PREFIX_1 0x1d
#else
#error "musig requires SATP_CURVE 521"
#endif

#include "keyagg_impl.h"
#include "session_impl.h"

#endif /* SATP_MODULE_MUSIG_MAIN_H */
