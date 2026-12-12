/* 2021-2026 Quantum Resistant Cryptographic Solutions Corporation
 * All Rights Reserved.
 *
 * NOTICE:
 * This software and all accompanying materials are the exclusive property of
 * Quantum Resistant Cryptographic Solutions Corporation (QRCS). The intellectual
 * and technical concepts contained herein are proprietary to QRCS and are
 * protected under applicable Canadian, U.S., and international copyright,
 * patent, and trade secret laws.
 *
 * CRYPTOGRAPHIC ALGORITHMS AND IMPLEMENTATIONS:
 * - This software includes implementations of cryptographic primitives and
 *   algorithms that are standardized or in the public domain, such as AES
 *   and SHA-3, which are not proprietary to QRCS.
 * - This software also includes cryptographic primitives, constructions, and
 *   algorithms designed by QRCS, including but not limited to RCS, SCB, CSX, QMAC, and
 *   related components, which are proprietary to QRCS.
 * - All source code, implementations, protocol compositions, optimizations,
 *   parameter selections, and engineering work contained in this software are
 *   original works of QRCS and are protected under this license.
 *
 * LICENSE AND USE RESTRICTIONS:
 * - This software is licensed under the Quantum Resistant Cryptographic Solutions
 *   Public Research and Evaluation License (QRCS-PREL), 2025-2026.
 * - Permission is granted solely for non-commercial evaluation, academic research,
 *   cryptographic analysis, interoperability testing, and feasibility assessment.
 * - Commercial use, production deployment, commercial redistribution, or
 *   integration into products or services is strictly prohibited without a
 *   separate written license agreement executed with QRCS.
 * - Licensing and authorized distribution are solely at the discretion of QRCS.
 *
 * EXPERIMENTAL CRYPTOGRAPHY NOTICE:
 * Portions of this software may include experimental, novel, or evolving
 * cryptographic designs. Use of this software is entirely at the user's risk.
 *
 * DISCLAIMER:
 * THIS SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO WARRANTIES OF MERCHANTABILITY, FITNESS
 * FOR A PARTICULAR PURPOSE, SECURITY, OR NON-INFRINGEMENT. QRCS DISCLAIMS ALL
 * LIABILITY FOR ANY DIRECT, INDIRECT, INCIDENTAL, OR CONSEQUENTIAL DAMAGES
 * ARISING FROM THE USE OR MISUSE OF THIS SOFTWARE.
 *
 * FULL LICENSE:
 * This software is subject to the Quantum Resistant Cryptographic Solutions
 * Public Research and Evaluation License (QRCS-PREL), 2025-2026. The complete license terms
 * are provided in the accompanying LICENSE file or at https://www.qrcscorp.ca.
 *
 * Written by: John G. Underhill
 * Contact: contact@qrcscorp.ca
 */

/*! \file ratchet_sync.h
* \brief Private single-owner ratchet barrier interface.
* \warning Explicit opt-in revision; not a released wire protocol.
* no legacy session may advertise this capability. All calls require the same exclusive
* owner, including packet I/O and crypto state. No concurrent legacy API use is allowed.
*/
#ifndef QSMD_RATCHET_SYNC_H
/*! \brief Internal synchronization header guard. */
#define QSMD_RATCHET_SYNC_H

#include "qsmd.h"

#if defined(QSMD_RATCHET_SYNC_EXPERIMENTAL) || defined(QSMD_RATCHET_SYNC_INTEGRATION)
#if defined(QSMD_RATCHET_SYNC_EXPERIMENTAL) && defined(QSMD_RATCHET_SYNC_INTEGRATION)
#error Select only one ratchet synchronization build mode.
#endif
#if defined(QSMD_RATCHET_SYNC_EXPERIMENTAL) && !defined(QSMD_KEX_TEST_ENABLED)
#error Experimental ratchet synchronization is restricted to isolated KEX test builds.
#endif

/*! \brief Select QSMD_RATCHET_SYNC_INTEGRATION explicitly for the synchronized native owner, or QSMD_RATCHET_SYNC_EXPERIMENTAL with KEX_TEST_ENABLED for the isolated diagnostic path. Neither mode is the legacy default. */
/*! \brief Provisional synchronized profile identifier, zero-padded to the native configuration extent. */
#if defined(QSMD_PRIVATE_PROFILE)
/*! \brief Private synchronized wire identifier selected by the protocol. */
#define QSMD_SYNC_PROFILE QSMD_PRIVATE_CONFIG_STRING
#elif defined(QSMD_RATCHET_SYNC_INTEGRATION) && (defined(QSMD_CONFIG_DILITHIUM_MCELIECE) || defined(QSMD_CONFIG_SPHINCS_MCELIECE))
/*! \brief Enable bounded request fragmentation only in a distinct McEliece wire profile. */
#define QSMD_SYNC_FRAGMENTED
#if defined(QSMD_CONFIG_DILITHIUM_MCELIECE) && defined(QSC_DILITHIUM_S3P65) && defined(QSC_MCELIECE_S3N4608T96)
/*! \brief Distinct fragmented ML-DSA-65 / McEliece-4608 profile. */
#define QSMD_SYNC_PROFILE "qsmd3_mldsa65_mc4608_rcs512"
#elif defined(QSMD_CONFIG_DILITHIUM_MCELIECE) && defined(QSC_DILITHIUM_S5P87) && defined(QSC_MCELIECE_S5N6688T128)
/*! \brief Distinct fragmented ML-DSA-87 / McEliece-6688 profile. */
#define QSMD_SYNC_PROFILE "qsmd3_mldsa87_mc6688_rcs512"
#elif defined(QSMD_CONFIG_DILITHIUM_MCELIECE) && defined(QSC_DILITHIUM_S5P87) && defined(QSC_MCELIECE_S6N6960T119)
/*! \brief Distinct fragmented ML-DSA-87 / McEliece-6960 profile. */
#define QSMD_SYNC_PROFILE "qsmd3_mldsa87_mc6960_rcs512"
#elif defined(QSMD_CONFIG_DILITHIUM_MCELIECE) && defined(QSC_DILITHIUM_S5P87) && defined(QSC_MCELIECE_S7N8192T128)
/*! \brief Distinct fragmented ML-DSA-87 / McEliece-8192 profile. */
#define QSMD_SYNC_PROFILE "qsmd3_mldsa87_mc8192_rcs512"
#elif defined(QSMD_CONFIG_SPHINCS_MCELIECE) && defined(QSC_SPHINCSPLUS_S3S192SHAKERS) && defined(QSC_MCELIECE_S3N4608T96)
/*! \brief Distinct fragmented SLH-DSA-192s / McEliece-4608 profile. */
#define QSMD_SYNC_PROFILE "qsmd3_slh192s_mc4608_rcs512"
#elif defined(QSMD_CONFIG_SPHINCS_MCELIECE) && defined(QSC_SPHINCSPLUS_S5S256SHAKERS) && defined(QSC_MCELIECE_S5N6688T128)
/*! \brief Distinct fragmented SLH-DSA-256s / McEliece-6688 profile. */
#define QSMD_SYNC_PROFILE "qsmd3_slh256s_mc6688_rcs512"
#elif defined(QSMD_CONFIG_SPHINCS_MCELIECE) && defined(QSC_SPHINCSPLUS_S5S256SHAKERS) && defined(QSC_MCELIECE_S6N6960T119)
/*! \brief Distinct fragmented SLH-DSA-256s / McEliece-6960 profile. */
#define QSMD_SYNC_PROFILE "qsmd3_slh256s_mc6960_rcs512"
#elif defined(QSMD_CONFIG_SPHINCS_MCELIECE) && defined(QSC_SPHINCSPLUS_S5S256SHAKERS) && defined(QSC_MCELIECE_S7N8192T128)
/*! \brief Distinct fragmented SLH-DSA-256s / McEliece-8192 profile. */
#define QSMD_SYNC_PROFILE "qsmd3_slh256s_mc8192_rcs512"
#else
#error Unsupported fragmented ratchet profile.
#endif
/*! \brief Provisional authenticated request fragment flag. */
#define QSMD_SYNC_FRAGMENT_FLAG 0x16U
/*! \brief Fragment record revision, separate from the unchanged barrier control revision. */
#define QSMD_SYNC_FRAGMENT_REVISION 3U
/*! \brief Fragment header size: revision, three reserved bytes, epoch BE64, offset BE32, total BE32. */
#define QSMD_SYNC_FRAGMENT_HEADER 20U
/*! \brief Maximum fragment data size, excluding metadata and tag. */
#define QSMD_SYNC_FRAGMENT_DATA (QSMD_MESSAGE_MAX - QSMD_MACTAG_SIZE - QSMD_SYNC_FRAGMENT_HEADER)
/*! \brief Fixed reassembled signed public-key request extent, derived solely from local profile. */
#define QSMD_SYNC_FRAGMENT_TOTAL (QSMD_ASYMMETRIC_SIGNATURE_SIZE + QSMD_HASH_SIZE + QSMD_ASYMMETRIC_ENCAPSULATION_KEY_SIZE)
#if QSMD_SYNC_FRAGMENT_TOTAL > 0xFFFFFFFFUL || QSMD_SYNC_FRAGMENT_DATA == 0U
#error Fragmented request exceeds its wire metadata extent.
#endif
#else
/*! \brief Original synchronized ML-KEM profile. */
#define QSMD_SYNC_PROFILE "qsmd2_mldsa87_mlkem1024_rcs512"
#endif

/*! \brief Synchronized authenticated control frame flag; not a published assignment. */
#define QSMD_SYNC_FLAG 0x15U
/*! \brief Synchronized control body revision. */
#define QSMD_SYNC_REVISION 2U
/*! \brief Exact plaintext control size: revision, operation, kind, reserved, epoch (BE64). */
#define QSMD_SYNC_CONTROL_SIZE 12U
/*! \brief Transaction deadline in milliseconds; owner must poll. */
#define QSMD_SYNC_TIMEOUT 30000U

/*! \brief Selected ratchet construction. */
typedef enum qsmd_sync_kind
{
	qsmd_sync_kind_none = 0U, /*!< No transaction. */
	qsmd_sync_kind_symmetric = 1U, /*!< Existing symmetric token construction. */
	qsmd_sync_kind_asymmetric = 2U /*!< Existing signed KEM construction (Duplex only). */
} qsmd_sync_kind;

/*! \brief Owner-only state-machine phase. */
typedef enum qsmd_sync_phase
{
	qsmd_sync_idle = 0U, /*!< Application traffic admitted. */
	qsmd_sync_wait_prepare, /*!< Responder intent sent; old application traffic admitted. */
	qsmd_sync_wait_drained, /*!< Coordinator barrier sent; only old inbound application traffic admitted. */
	qsmd_sync_wait_exchange, /*!< Responder drained; expects selected ratchet request. */
	qsmd_sync_wait_response, /*!< Coordinator expects asymmetric response. */
	qsmd_sync_wait_confirm, /*!< Responder installed candidate keys; expects new-key confirmation. */
	qsmd_sync_wait_confirmed, /*!< Coordinator installed candidate keys; expects new-key acknowledgement. */
	qsmd_sync_terminal /*!< No further operation allowed. */
} qsmd_sync_phase;

/*! \brief Result of a local ratchet request, retained until next accepted request. */
typedef enum qsmd_sync_disposition
{
	qsmd_sync_no_request = 0U, /*!< No locally initiated request. */
	qsmd_sync_pending, /*!< Local request accepted but not confirmed. */
	qsmd_sync_completed, /*!< Local request confirmed under new keys. */
	qsmd_sync_superseded, /*!< Different-kind coordinator selection won. */
	qsmd_sync_request_failed /*!< Session terminated before request completion. */
} qsmd_sync_disposition;

/*! \brief Operation result; separate from ratchet completion disposition. */
typedef enum qsmd_sync_result
{
	qsmd_sync_control = 0U, /*!< Control processed or request admitted. */
	qsmd_sync_message, /*!< Application message sent or authenticated plaintext received. */
	qsmd_sync_busy, /*!< Local operation rejected before mutation; retry after transition. */
	qsmd_sync_invalid, /*!< Invalid local argument or unsupported kind; no mutation. */
	qsmd_sync_failed /*!< Terminal failure; socket shutdown and key disposal. */
} qsmd_sync_result;

/*! \brief Private per-session barrier state; never copy or use from another thread. */
typedef struct qsmd_sync_state
{
	qsmd_connection_state* connection; /*!< Borrowed exclusive established native state; owner retains socket lifetime. */
	uint64_t epoch; /*!< Locally confirmed epoch, initially zero. */
	uint64_t started; /*!< Monotonic transaction stopwatch, zero when idle. */
	qsmd_sync_phase phase; /*!< Current phase. */
	qsmd_sync_kind kind; /*!< Selected kind or outstanding local intent. */
	qsmd_sync_disposition disposition; /*!< Last local request outcome. */
	bool intent_seen; /*!< Coordinator received one crossing intent for this transaction. */
#if defined(QSMD_SYNC_FRAGMENTED)
	uint8_t* fragment; /*!< Owned fixed-size request reassembly, released on completion or abort. */
	size_t fragment_used; /*!< Authenticated contiguous bytes received. */
#endif
} qsmd_sync_state;

/*! \brief Initialize fresh barrier state for an distinct revision connection.
* \param state: Writable, previously unused state.
* \param connection: Borrowed established session, exclusively owned for its remaining lifetime.
* \return True on success; false on invalid connection. No socket ownership transfer.
* \warning Requires a successful native handshake using the distinct revision profile; does not perform a handshake itself. Not a stable public ABI.
*/
bool qsmd_sync_initialize(qsmd_sync_state* state, qsmd_connection_state* connection);

/*! \brief Check active transaction deadline; abort on expiry or invalidated session.
* \param state: Initialized exclusive state.
* \return True if usable; false if terminal or invalid. Owner must poll even without traffic.
*/
bool qsmd_sync_poll(qsmd_sync_state* state);

/*! \brief Abort session, erase cipher and pending key state and shut down the socket.
* \param state: Initialized exclusive state; repeat safe. Owner closes socket and disposes native object later.
*/
void qsmd_sync_abort(qsmd_sync_state* state);

/*! \brief Admit a local ratchet request, without reporting completion.
* \param state: Initialized exclusive state.
* \param kind: Requested supported construction.
* \return Control on admission, busy/invalid before mutation, failed on terminal error.
*/
qsmd_sync_result qsmd_sync_request(qsmd_sync_state* state, qsmd_sync_kind kind);

/*! \brief Send application data only when permitted by the traffic barrier.
* \param state: Initialized exclusive state.
* \param message: Readable non-overlapping plaintext of length bytes.
* \param length: Nonzero plaintext length within the profile limit.
* \param frame: Writable scratch buffer, separate from message, at least header+length+tag bytes.
* \param capacity: Actual frame extent in bytes.
* \return Message on full send; busy/invalid before mutation; failed on terminal error.
* \warning Integration mode requires the nonblocking owner transport and uses absolute frame/transaction deadlines. Legacy diagnostic mode retains blocking transport. No concurrent native operations.
*/
qsmd_sync_result qsmd_sync_send(qsmd_sync_state* state, const uint8_t* message, size_t length, uint8_t* frame, size_t capacity);

/*! \brief Process one complete received frame in TCP order.
* \param state: Initialized exclusive state.
* \param packet: Borrowed decoded header and accessible payload; no concurrent access.
* \param payload_length: Exact accessible payload extent.
* \param output: Writable non-overlapping plaintext buffer; required for application frames only.
* \param capacity: Actual output extent in bytes.
* \param written: Writable plaintext length, zero on non-message results.
* \return Message for authenticated application data; control for processed control; invalid on insufficient local output before mutation (same frame may be retried); failed on protocol/crypto error.
*/
qsmd_sync_result qsmd_sync_process(qsmd_sync_state* state, const qsmd_network_packet* packet, size_t payload_length, uint8_t* output, size_t capacity, size_t* written);

#if defined(QSMD_RATCHET_SYNC_INTEGRATION)
/*! \brief Exclusive session-owner callback, invoked after a message and on periodic ticks.
* \param state: Borrowed synchronized session; use only sync_send and sync_request for operations.
* \param context: Application-owned context, retained until session returns.
* \param message: Borrowed authenticated bytes valid only during call, NULL for a tick.
* \param length: Exact byte count, zero for tick.
* \return True to continue; false requests local termination.
* \warning Must return promptly. No reentry, concurrent access, raw socket writes, raw packet operations or retaining state.
*/
typedef bool (*qsmd_sync_owner_callback)(qsmd_sync_state* state, void* context, const uint8_t* message, size_t length);

/*! \brief Run the exclusive synchronized owner on an already authenticated connection.
* \param connection: Borrowed established connection, exclusively owned until return. Socket is shut down but not closed.
* \param callback: Owner callback; false requests termination. No raw socket or cipher operations permitted.
* \param context: Borrowed application context, valid until return.
* \param interval: Automatic rekey interval in milliseconds; zero disables scheduling.
* \param kind: Scheduled ratchet construction, or none when interval is zero.
* \return No error on requested stop; otherwise native status. After admission, session cipher state is invalidated on return; invalid arguments leave the connection unchanged.
*/
qsmd_errors qsmd_sync_run(qsmd_connection_state* connection, qsmd_sync_owner_callback callback, void* context, uint64_t interval, qsmd_sync_kind kind);

/*! \brief Authenticate a connected TCP socket as initiator and run the synchronized owner.
* \param socket: Borrowed connected blocking TCP socket; exclusive access until return. Caller retains descriptor ownership and must close after return.
* \param identity: Borrowed local signing identity with matching profile and valid expiry.
* \param peer: Borrowed pinned verification credential with matching profile and valid expiry.
* \param callback: Exclusive session-owner callback, not retained after return.
* \param context: Borrowed callback context.
* \param interval: Automatic ratchet interval in milliseconds, zero disables scheduling.
* \param kind: Scheduled ratchet construction, or none when disabled.
* \return Native status; on an admitted call the transport is shut down on return, and native secrets are erased. Validation failures do not consume the socket.
*/
qsmd_errors qsmd_sync_initiate(qsc_socket* socket, const qsmd_server_signature_key* identity, const qsmd_client_verification_key* peer, qsmd_sync_owner_callback callback, void* context, uint64_t interval, qsmd_sync_kind kind);

/*! \brief Authenticate a connected TCP socket as responder and run the synchronized owner.
* \param socket: Borrowed connected blocking TCP socket; exclusive access until return. Caller retains descriptor ownership and must close after return.
* \param identity: Borrowed local signing identity with matching profile and valid expiry.
* \param key_query: Borrowed pinned-peer verification lookup; must enforce identity, validity and revocation.
* \param callback: Exclusive session-owner callback, not retained after return.
* \param context: Borrowed callback context.
* \param interval: Automatic ratchet interval in milliseconds, zero disables scheduling.
* \param kind: Scheduled ratchet construction, or none when disabled.
* \return Native status; on an admitted call the transport is shut down on return, and native secrets are erased. Validation failures do not consume the socket.
*/
qsmd_errors qsmd_sync_respond(qsc_socket* socket, const qsmd_server_signature_key* identity, bool (*key_query)(uint8_t*, const uint8_t*), qsmd_sync_owner_callback callback, void* context, uint64_t interval, qsmd_sync_kind kind);
#endif

#endif
#endif
