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

#include "client.h"
#include "transport.h"
#include "kex.h"
#include "logger.h"
#include "acp.h"
#include "async.h"
#include "intutils.h"
#include "memutils.h"
#include "sha3.h"
#include "socketserver.h"
#include "timestamp.h"

#if defined(QSMD_RATCHET_SYNC_INTEGRATION)
#include "ratchet_sync.h"

/*! \brief Send a complete frame on an exclusive nonblocking synchronized socket.
* \param sock: Borrowed socket in nonblocking mode.
* \param input: Readable frame of length bytes.
* \param length: Exact byte count.
* \param flag: Native send flags.
* \param started: Active ratchet stopwatch origin, zero for a new frame deadline.
* \return Length on complete transmission before deadline, zero on any failure; a prefix may have been sent.
* \warning Any short or failed transmission is terminal; never retry the frame.
*/
static size_t qsmd_sync_send_all(const qsc_socket* sock, const uint8_t* input, size_t length, qsc_socket_send_flags flag, uint64_t started)
{
	struct timeval timeout;
	uint64_t start;
	uint64_t elapsed;
	uint64_t remaining;
	size_t pos;
	size_t count;
	qsc_socket_exceptions status;

	start = (started == 0U) ? qsc_timerex_stopwatch_start() : started;
	pos = 0U;

	while (start != 0U && pos < length)
	{
		elapsed = qsc_timerex_stopwatch_elapsed(start);

		if (elapsed >= QSMD_FRAME_TIMEOUT)
		{
			break;
		}

		qsc_socket_set_last_error(qsc_socket_exception_success);
		count = qsc_socket_send(sock, input + pos, length - pos, flag);

		if (count != 0U)
		{
			pos += count;
		}
		else
		{
			status = qsc_socket_get_last_error();

			if (status != qsc_socket_exception_would_block && status != qsc_socket_exception_blocking_cancelled)
			{
				break;
			}

			remaining = QSMD_FRAME_TIMEOUT - elapsed;
			timeout.tv_sec = (long)(remaining / 1000U);
			timeout.tv_usec = (long)((remaining % 1000U) * 1000U);

			if (qsc_socket_send_ready(sock, &timeout) == false)
			{
				break;
			}
		}
	}

	return (start != 0U && pos == length && qsc_timerex_stopwatch_elapsed(start) < QSMD_FRAME_TIMEOUT) ? pos : 0U;
}
#else
/*! \brief Retain the original complete-send implementation for legacy and isolated tests.
* \param sock: Borrowed blocking socket. \param input: Readable frame of length bytes.
* \param length: Exact byte count. \param flag: Native send flags.
* \param started: Unused deadline origin in legacy and isolated test builds.
* \return Complete byte count or zero on failure.
*/
static inline size_t qsmd_sync_send_all(const qsc_socket* sock, const uint8_t* input, size_t length, qsc_socket_send_flags flag, uint64_t started)
{
	(void)started;
	return qsc_socket_send_all(sock, input, length, flag);
}
#endif

/** \cond */
/*! \brief Receiver context borrowed by one worker until it is joined. */
typedef struct client_receiver_state
{
	qsmd_connection_state* pcns; /*!< Session owned by the connection lifecycle. */
	void (*callback)(qsmd_connection_state*, const uint8_t*, size_t); /*!< Borrowed callback; data and session pointers valid during invocation only. */
} client_receiver_state;

/*! \brief Receiver context borrowed by one worker until it is joined. */
typedef struct listener_receiver_state
{
	qsmd_connection_state* pcns; /*!< Session owned by the connection lifecycle. */
	void (*callback)(qsmd_connection_state*, const uint8_t*, size_t); /*!< Borrowed callback; data and session pointers valid during invocation only. */
} listener_receiver_state;

/*! \brief Listener worker arguments. */
typedef struct listener_receive_loop_args
{
	listener_receiver_state* prcv; /*!< Borrowed receiver context, retained until worker join. */
} listener_receive_loop_args;
/** \endcond */

#if defined(QSMD_ASYMMETRIC_RATCHET)
/** \cond */
/*! \brief Authenticated asymmetric ratchet request payload size. */
#define QSMD_ASYMMETRIC_RATCHET_REQUEST_MESSAGE_SIZE (QSMD_ASYMMETRIC_ENCAPSULATION_KEY_SIZE + QSMD_ASYMMETRIC_SIGNATURE_SIZE + QSMD_HASH_SIZE + QSMD_MACTAG_SIZE)
/*! \brief Complete asymmetric ratchet request frame size. */
#define QSMD_ASYMMETRIC_RATCHET_REQUEST_PACKET_SIZE (QSMD_HEADER_SIZE + QSMD_ASYMMETRIC_ENCAPSULATION_KEY_SIZE + QSMD_ASYMMETRIC_SIGNATURE_SIZE + QSMD_HASH_SIZE + QSMD_MACTAG_SIZE)
/*! \brief Authenticated asymmetric ratchet response payload size. */
#define QSMD_ASYMMETRIC_RATCHET_RESPONSE_MESSAGE_SIZE (QSMD_ASYMMETRIC_CIPHER_TEXT_SIZE + QSMD_ASYMMETRIC_SIGNATURE_SIZE + QSMD_HASH_SIZE + QSMD_MACTAG_SIZE)
/*! \brief Complete asymmetric ratchet response frame size. */
#define QSMD_ASYMMETRIC_RATCHET_RESPONSE_PACKET_SIZE (QSMD_HEADER_SIZE + QSMD_ASYMMETRIC_CIPHER_TEXT_SIZE + QSMD_ASYMMETRIC_SIGNATURE_SIZE + QSMD_HASH_SIZE + QSMD_MACTAG_SIZE)

/** \endcond */
#endif

/* Private Functions */

/** \cond */
/*! \brief Initialize initiator handshake and directional session state.
* \param kcs: Writable handshake state.
* \param cns: Exclusive writable session state.
* \param kset: Borrowed local signing identity.
* \param rverkey: Borrowed trusted peer verification record.
*/
static void client_duplex_state_initialize(qsmd_kex_duplex_client_state* kcs, qsmd_connection_state* cns, const qsmd_server_signature_key* kset, const qsmd_client_verification_key* rverkey)
{
	qsc_memutils_copy(kcs->verkey, kset->verkey, QSMD_ASYMMETRIC_VERIFY_KEY_SIZE);
	qsc_memutils_copy(kcs->sigkey, kset->sigkey, QSMD_ASYMMETRIC_SIGNING_KEY_SIZE);
	qsc_memutils_copy(kcs->keyid, rverkey->keyid, QSMD_KEYID_SIZE);
	qsc_memutils_copy(kcs->rverkey, rverkey->verkey, QSMD_ASYMMETRIC_VERIFY_KEY_SIZE);
#if defined(QSMD_ASYMMETRIC_RATCHET)
	qsc_memutils_clear(cns->rtcs, QSMD_SYMMETRIC_KEY_SIZE);
	qsc_memutils_clear(cns->enckey, sizeof(cns->enckey));
	qsc_memutils_secure_erase(cns->deckey, sizeof(cns->deckey));
#endif
	kcs->expiration = (kset->expiration < rverkey->expiration) ? kset->expiration : rverkey->expiration;
	cns->target.instance = qsc_acp_uint32();
	qsc_rcs_dispose(&cns->rxcpr);
	qsc_rcs_dispose(&cns->txcpr);
	cns->exflag = qsmd_flag_none;
	cns->cid = 0U;
	cns->rxseq = 0U;
	cns->txseq = 0U;
	cns->receiver = false;
}

/*! \brief Initialize responder handshake and directional session state.
* \param kss: Writable handshake state.
* \param rcv: Borrowed receiver context with exclusive session state.
* \param kset: Borrowed local signing identity.
* \param key_query: Borrowed verification-key lookup callback; retained for the handshake.
*/
static void listener_duplex_state_initialize(qsmd_kex_duplex_server_state* kss, listener_receiver_state* rcv, 
	const qsmd_server_signature_key* kset, bool (*key_query)(uint8_t* rvkey, const uint8_t* pkid))
{
	qsc_memutils_copy(kss->keyid, kset->keyid, QSMD_KEYID_SIZE);
	qsc_memutils_copy(kss->sigkey, kset->sigkey, QSMD_ASYMMETRIC_SIGNING_KEY_SIZE);
	qsc_memutils_copy(kss->verkey, kset->verkey, QSMD_ASYMMETRIC_VERIFY_KEY_SIZE);
	kss->key_query = key_query;
	kss->expiration = kset->expiration;
	qsc_rcs_dispose(&rcv->pcns->rxcpr);
	qsc_rcs_dispose(&rcv->pcns->txcpr);
#if defined(QSMD_ASYMMETRIC_RATCHET)
	qsc_memutils_clear(&rcv->pcns->rtcs, QSMD_SYMMETRIC_KEY_SIZE);
	qsc_memutils_clear(rcv->pcns->enckey, sizeof(rcv->pcns->enckey));
	qsc_memutils_secure_erase(rcv->pcns->deckey, sizeof(rcv->pcns->deckey));
#endif
	rcv->pcns->exflag = qsmd_flag_none;
	rcv->pcns->cid = 0U;
	rcv->pcns->rxseq = 0U;
	rcv->pcns->txseq = 0U;
	rcv->pcns->receiver = true;
}

#if defined(QSMD_ASYMMETRIC_RATCHET)
/*! \brief Checks whether a locally generated asymmetric ratchet request is pending.
* \param cns: [const qsmd_connection_state*] Initialized session, locked by caller.
* \return [bool] True when the public encapsulation slot is occupied.
* \details The public key slot is cleared on initialization and completion; an all-zero generated key is rejected.
*/
static bool asymmetric_ratchet_pending(const qsmd_connection_state* cns)
{
	return (qsc_memutils_zeroed(cns->enckey, sizeof(cns->enckey)) == false);
}

/*! \brief Rekeys both cipher states while the caller owns the session transmit lock.
* \param cns: [qsmd_connection_state*] Initialized session.
* \param secret: [const uint8_t*] Ratchet input, borrowed for this call.
* \param seclen: [size_t] Input length in bytes.
*/
static void symmetric_ratchet(qsmd_connection_state* cns, const uint8_t* secret, size_t seclen)
{
	qsc_keccak_state kstate = { 0 };
	qsc_rcs_keyparams kp = { 0 };
	uint8_t prnd[(QSC_KECCAK_512_RATE * 3)] = { 0U };

	/* re-key the ciphers using the token, ratchet key, and configuration name */
	qsc_cshake_initialize(&kstate, qsc_keccak_rate_512, secret, seclen, (const uint8_t*)QSMD_CONFIG_STRING, QSMD_CONFIG_SIZE, cns->rtcs, QSMD_SYMMETRIC_KEY_SIZE);
	/* re-key the ciphers using the symmetric ratchet key */
	qsc_cshake_squeezeblocks(&kstate, qsc_keccak_rate_512, prnd, 3);

	if (cns->receiver == true)
	{
		/* initialize for decryption, and raise client channel rx */
		kp.key = prnd;
		kp.keylen = QSMD_SYMMETRIC_KEY_SIZE;
		kp.nonce = ((uint8_t*)prnd + QSMD_SYMMETRIC_KEY_SIZE);
		kp.info = NULL;
		kp.infolen = 0U;
		qsc_rcs_initialize(&cns->rxcpr, &kp, false);

		/* initialize for encryption, and raise client channel tx */
		kp.key = prnd + QSMD_SYMMETRIC_KEY_SIZE + QSMD_NONCE_SIZE;
		kp.keylen = QSMD_SYMMETRIC_KEY_SIZE;
		kp.nonce = ((uint8_t*)prnd + QSMD_SYMMETRIC_KEY_SIZE + QSMD_NONCE_SIZE + QSMD_SYMMETRIC_KEY_SIZE);
		kp.info = NULL;
		kp.infolen = 0U;
		qsc_rcs_initialize(&cns->txcpr, &kp, true);
	}
	else
	{
		/* initialize for encryption, and raise tx */
		kp.key = prnd;
		kp.keylen = QSMD_SYMMETRIC_KEY_SIZE;
		kp.nonce = ((uint8_t*)prnd + QSMD_SYMMETRIC_KEY_SIZE);
		kp.info = NULL;
		kp.infolen = 0U;
		qsc_rcs_initialize(&cns->txcpr, &kp, true);

		/* initialize decryption, and raise rx */
		kp.key = prnd + QSMD_SYMMETRIC_KEY_SIZE + QSMD_NONCE_SIZE;
		kp.keylen = QSMD_SYMMETRIC_KEY_SIZE;
		kp.nonce = ((uint8_t*)prnd + QSMD_SYMMETRIC_KEY_SIZE + QSMD_NONCE_SIZE + QSMD_SYMMETRIC_KEY_SIZE);
		kp.info = NULL;
		kp.infolen = 0U;
		qsc_rcs_initialize(&cns->rxcpr, &kp, false);
	}

	/* permute key state and store next key */
	qsc_keccak_permute(&kstate, QSC_KECCAK_PERMUTATION_ROUNDS);
	qsc_memutils_copy(cns->rtcs, (uint8_t*)kstate.state, QSMD_SYMMETRIC_KEY_SIZE);
	/* erase the key array */
	qsc_memutils_secure_erase(prnd, sizeof(prnd));
	qsc_memutils_secure_erase((uint8_t*)&kp, sizeof(qsc_rcs_keyparams));
	qsc_memutils_secure_erase(&kstate, sizeof(kstate));
}

/*! \brief Authenticates and applies a complete symmetric ratchet request.
* \param cns: [qsmd_connection_state*] Established session, locked by caller.
* \param packetin: [const qsmd_network_packet*] Borrowed control packet with accessible payload of msglen bytes.
* \return [bool] True on completion; false requires session termination.
*/
static bool symmetric_ratchet_response(qsmd_connection_state* cns, const qsmd_network_packet* packetin)
{
	uint8_t rkey[QSMD_RTOK_SIZE] = { 0U };
	uint8_t shdr[QSMD_HEADER_SIZE] = { 0U };
	size_t mlen;
	bool res;

	res = false;

	if (cns->exflag == qsmd_flag_session_established && asymmetric_ratchet_pending(cns) == false &&
		packetin->flag == qsmd_flag_symmetric_ratchet_request && packetin->pmessage != NULL &&
		packetin->sequence == cns->rxseq + 1U && packetin->msglen == QSMD_RTOK_SIZE + QSMD_MACTAG_SIZE)
	{
		/* serialize the header and add it to the ciphers associated data */
		qsmd_packet_header_serialize(packetin, shdr);
		qsc_rcs_set_associated(&cns->rxcpr, shdr, QSMD_HEADER_SIZE);
		mlen = packetin->msglen - (size_t)QSMD_MACTAG_SIZE;

		/* authenticate then decrypt the data */
		if (qsc_rcs_transform(&cns->rxcpr, rkey, packetin->pmessage, mlen) == true)
		{
			cns->rxseq += 1U;
			/* inject into key state */
			symmetric_ratchet(cns, rkey, sizeof(rkey));
			res = true;
		}
	}

	qsc_memutils_secure_erase(rkey, sizeof(rkey));
	qsc_memutils_secure_erase(shdr, sizeof(shdr));

	return res;
}
#endif

#if defined(QSMD_ASYMMETRIC_RATCHET)
/*! \brief Verify the complete signed public-key object and send the existing KEM response.
* \param cns: Exclusive established connection, owned by caller.
* \param imsg: Borrowed authenticated signed request of exact profile-derived size.
* \param started: Active transaction stopwatch origin, zero for legacy operation.
* \return True on full response transmission and key transition; false requires terminal abort.
*/
static bool asymmetric_ratchet_response_plain(qsmd_connection_state* cns, const uint8_t* imsg, uint64_t started)
{
	qsmd_network_packet pkt = { 0U };
	uint8_t rhash[QSMD_HASH_SIZE] = { 0U };
	uint8_t lhash[QSMD_HASH_SIZE] = { 0U };
	uint8_t khash[QSMD_HASH_SIZE] = { 0U };
	uint8_t ssec[QSMD_ASYMMETRIC_SECRET_SIZE] = { 0U };
	uint8_t omsg[QSMD_ASYMMETRIC_RATCHET_RESPONSE_PACKET_SIZE] = { 0U };
	uint8_t mtmp[QSMD_ASYMMETRIC_SIGNATURE_SIZE + QSMD_HASH_SIZE + QSMD_ASYMMETRIC_CIPHER_TEXT_SIZE] = { 0U };
	const size_t prefix = QSMD_ASYMMETRIC_SIGNATURE_SIZE + QSMD_HASH_SIZE;
	const uint8_t* rpub = imsg + prefix;
	size_t mlen;
	bool res;

	res = false;
	mlen = 0U;

	if (cns->txseq != UINT64_MAX && qsmd_signature_verify(rhash, &mlen, imsg, prefix, cns->verkey) && mlen == QSMD_HASH_SIZE)
	{
		qsc_sha3_compute512(lhash, rpub, QSMD_ASYMMETRIC_ENCAPSULATION_KEY_SIZE);

		if (qsc_intutils_verify(rhash, lhash, sizeof(rhash)) == 0 && qsmd_cipher_encapsulate(ssec, mtmp + prefix, rpub, qsc_acp_generate))
		{
			qsc_sha3_compute512(khash, mtmp + prefix, QSMD_ASYMMETRIC_CIPHER_TEXT_SIZE);
			mlen = 0U;

			if (qsmd_signature_sign(mtmp, &mlen, khash, sizeof(khash), cns->sigkey, qsc_acp_generate) && mlen == prefix)
			{
				cns->txseq += 1U;
				pkt.flag = qsmd_flag_asymmetric_ratchet_response;
				pkt.msglen = QSMD_ASYMMETRIC_RATCHET_RESPONSE_MESSAGE_SIZE;
				pkt.sequence = cns->txseq;
#if defined(QSMD_RATCHET_SYNC_EXPERIMENTAL) || defined(QSMD_RATCHET_SYNC_INTEGRATION)
				qsmd_packet_set_utc_time(&pkt);
#endif
				qsmd_packet_header_serialize(&pkt, omsg);
				qsc_rcs_set_associated(&cns->txcpr, omsg, QSMD_HEADER_SIZE);

				if (qsc_rcs_transform(&cns->txcpr, omsg + QSMD_HEADER_SIZE, mtmp, sizeof(mtmp)) &&
					qsmd_sync_send_all(&cns->target, omsg, sizeof(omsg), qsc_socket_send_flag_none, started) == sizeof(omsg))
				{
					symmetric_ratchet(cns, ssec, sizeof(ssec));
					res = true;
				}
			}
		}
	}

	qsc_memutils_secure_erase(rhash, sizeof(rhash));
	qsc_memutils_secure_erase(lhash, sizeof(lhash));
	qsc_memutils_secure_erase(khash, sizeof(khash));
	qsc_memutils_secure_erase(ssec, sizeof(ssec));
	qsc_memutils_secure_erase(omsg, sizeof(omsg));
	qsc_memutils_secure_erase(mtmp, sizeof(mtmp));
	return res;
}

#if !defined(QSMD_SYNC_FRAGMENTED)
/*! \brief Authenticate a complete unfragmented request and invoke the common response path.
* \param cns: Exclusive established connection, locked by caller.
* \param packetin: Borrowed complete frame with accessible payload of msglen bytes.
* \param started: Active transaction stopwatch origin, zero for legacy operation.
* \return True on completion; false requires terminal abort.
*/
static bool asymmetric_ratchet_response(qsmd_connection_state* cns, const qsmd_network_packet* packetin, uint64_t started)
{
	uint8_t shdr[QSMD_HEADER_SIZE] = { 0U };
	const size_t length = QSMD_ASYMMETRIC_RATCHET_REQUEST_MESSAGE_SIZE - QSMD_MACTAG_SIZE;
	bool res;

	res = false;

	if (QSMD_ASYMMETRIC_RATCHET_REQUEST_MESSAGE_SIZE <= QSMD_MESSAGE_MAX && cns->exflag == qsmd_flag_session_established &&
		asymmetric_ratchet_pending(cns) == false && packetin->flag == qsmd_flag_asymmetric_ratchet_request && packetin->pmessage != NULL &&
		cns->rxseq != UINT64_MAX && packetin->sequence == cns->rxseq + 1U && packetin->msglen == QSMD_ASYMMETRIC_RATCHET_REQUEST_MESSAGE_SIZE)
	{
		uint8_t imsg[QSMD_ASYMMETRIC_RATCHET_REQUEST_MESSAGE_SIZE - QSMD_MACTAG_SIZE] = { 0U };

		qsmd_packet_header_serialize(packetin, shdr);
		qsc_rcs_set_associated(&cns->rxcpr, shdr, sizeof(shdr));

		if (qsc_rcs_transform(&cns->rxcpr, imsg, packetin->pmessage, length))
		{
			cns->rxseq += 1U;
			res = asymmetric_ratchet_response_plain(cns, imsg, started);
		}

		qsc_memutils_secure_erase(imsg, sizeof(imsg));
	}

	qsc_memutils_secure_erase(shdr, sizeof(shdr));
	return res;
}
#endif

/*! \brief Authenticates the expected response, commits the new epoch and erases pending keys.
* \param cns: [qsmd_connection_state*] Established session, locked by caller.
* \param packetin: [const qsmd_network_packet*] Borrowed control packet with accessible payload of msglen bytes.
* \return [bool] True on completion; false requires session termination.
*/
static bool asymmetric_ratchet_finalize(qsmd_connection_state* cns, const qsmd_network_packet* packetin)
{
	uint8_t imsg[QSMD_ASYMMETRIC_CIPHER_TEXT_SIZE + QSMD_ASYMMETRIC_SIGNATURE_SIZE + QSMD_HASH_SIZE] = { 0 };
	uint8_t rhash[QSMD_HASH_SIZE] = { 0 };
	uint8_t shdr[QSMD_HEADER_SIZE] = { 0 };
	uint8_t ssec[QSMD_ASYMMETRIC_SECRET_SIZE] = { 0 };
	size_t mlen;
	size_t mpos;
	bool res;

	res = false;
	mlen = 0U;
	mpos = QSMD_ASYMMETRIC_SIGNATURE_SIZE + QSMD_HASH_SIZE;

	if (cns->exflag == qsmd_flag_session_established && asymmetric_ratchet_pending(cns) == true &&
		packetin->flag == qsmd_flag_asymmetric_ratchet_response && packetin->pmessage != NULL &&
		packetin->sequence == cns->rxseq + 1U && packetin->msglen == QSMD_ASYMMETRIC_RATCHET_RESPONSE_MESSAGE_SIZE)
	{
		/* serialize the header and add it to the ciphers associated data */
		qsmd_packet_header_serialize(packetin, shdr);
		qsc_rcs_set_associated(&cns->rxcpr, shdr, QSMD_HEADER_SIZE);
		mlen = packetin->msglen - (size_t)QSMD_MACTAG_SIZE;

		/* authenticate then decrypt the data */
		if (qsc_rcs_transform(&cns->rxcpr, imsg, packetin->pmessage, mlen) == true)
		{
			/* verify the signature using the senders public key */
			if (qsmd_signature_verify(rhash, &mlen, imsg, mpos, cns->verkey) == true && mlen == QSMD_HASH_SIZE)
			{
				uint8_t lhash[QSMD_HASH_SIZE] = { 0U };

				/* compute a hash of cipher-text */
				qsc_sha3_compute512(lhash, imsg + mpos, QSMD_ASYMMETRIC_CIPHER_TEXT_SIZE);

				/* verify the embedded hash against a hash of the cipher-text */
				if (qsc_intutils_verify(rhash, lhash, QSMD_HASH_SIZE) == 0)
				{
					/* decapsulate the secret */
					res = qsmd_cipher_decapsulate(ssec, imsg + mpos, cns->deckey);

					if (res == true)
					{
						cns->rxseq += 1U;

						/* pass the secret to the symmetric ratchet */
						symmetric_ratchet(cns, ssec, sizeof(ssec));
					}

					qsc_memutils_secure_erase(ssec, sizeof(ssec));
				}

				qsc_memutils_secure_erase(lhash, sizeof(lhash));
			}
		}
	}

	qsc_memutils_secure_erase(imsg, sizeof(imsg));
	qsc_memutils_secure_erase(rhash, sizeof(rhash));
	qsc_memutils_secure_erase(shdr, sizeof(shdr));
	qsc_memutils_secure_erase(ssec, sizeof(ssec));

	qsc_memutils_secure_erase(cns->deckey, sizeof(cns->deckey));
	qsc_memutils_clear(cns->enckey, sizeof(cns->enckey));

	return res;
}
#endif

#if defined(QSMD_ASYMMETRIC_RATCHET)
/*! \brief Processes a ratchet frame under the session lock.
* \param cns: [qsmd_connection_state*] Active session with an initialized lock.
* \param packet: [const qsmd_network_packet*] Borrowed, complete control frame.
* \param started: Active ratchet stopwatch origin; zero for legacy operation.
* \return [bool] True on successful processing; false invalidates the session.
* \warning The legacy wire protocol still requires peer traffic to be quiescent during rekey.
*/
static bool ratchet_dispatch_internal(qsmd_connection_state* cns, const qsmd_network_packet* packet, uint64_t started)
{
	bool res;

	res = false;
#if defined(QSMD_SYNC_FRAGMENTED)
	(void)started;
#endif

	if (cns->txlock != NULL)
	{
		qsc_async_mutex_lock(cns->txlock);

		if (packet->flag == qsmd_flag_symmetric_ratchet_request)
		{
			res = symmetric_ratchet_response(cns, packet);
		}
#if !defined(QSMD_SYNC_FRAGMENTED)
		else if (packet->flag == qsmd_flag_asymmetric_ratchet_request)
		{
			res = asymmetric_ratchet_response(cns, packet, started);
		}
#endif
		else if (packet->flag == qsmd_flag_asymmetric_ratchet_response)
		{
			res = asymmetric_ratchet_finalize(cns, packet);
		}

		if (res == false)
		{
			cns->exflag = qsmd_flag_none;
			qsc_memutils_secure_erase(cns->deckey, sizeof(cns->deckey));
			qsc_memutils_clear(cns->enckey, sizeof(cns->enckey));
			(void)qsc_socket_shut_down(&cns->target, qsc_socket_shut_down_flag_both);
		}

		qsc_async_mutex_unlock(cns->txlock);
	}

	return res;
}


/*! \brief Dispatch the legacy quiescent ratchet operation.
* \param cns: Established legacy connection. \param packet: Borrowed complete control frame.
* \return True on successful operation; false invalidates the session.
*/
static bool ratchet_dispatch(qsmd_connection_state* cns, const qsmd_network_packet* packet)
{
	return ratchet_dispatch_internal(cns, packet, 0U);
}
#endif

/*! \brief Dispose the receiver-owned connection state.
* \param prcv: Borrowed receiver context; no concurrent use of disposed state.
*/
static void client_connection_dispose(client_receiver_state* prcv)
{
	/* The owner closes the native socket before erasing its state. */
	qsmd_connection_close(prcv->pcns, qsmd_error_none, false);
	qsmd_connection_state_dispose(prcv->pcns);
}

/*! \brief Receive and process frames on the client receiver thread.
* \param prcv: Borrowed client receiver context, retained until worker join.
*/
static void client_receive_loop(void* prcv)
{
	QSMD_ASSERT(prcv != NULL);

	qsmd_network_packet pkt = { 0 };
	char cadd[QSC_SOCKET_ADDRESS_MAX_SIZE] = { 0 };
	client_receiver_state* pprcv;
	uint8_t* rbuf;
	size_t mlen;
	size_t plen;
	size_t capacity;
	uint64_t frame_start;
	size_t slen;
	qsmd_errors qerr;

	pprcv = (client_receiver_state*)prcv;
	qsc_memutils_copy(cadd, (const char*)pprcv->pcns->target.address, sizeof(cadd));

	capacity = QSMD_HEADER_SIZE;
	rbuf = (uint8_t*)qsc_memutils_malloc(capacity);

	if (rbuf != NULL)
	{
		while (pprcv->pcns->target.connection_status == qsc_socket_state_connected)
		{
			mlen = 0U;
			slen = 0U;
			qsc_memutils_clear(rbuf, QSMD_HEADER_SIZE);

			plen = qsmd_transport_header(&pprcv->pcns->target, rbuf, &frame_start);

			if (plen == QSMD_HEADER_SIZE)
			{
				qsmd_packet_header_deserialize(rbuf, &pkt);

				if (pkt.msglen > 0U && pkt.msglen <= QSMD_MESSAGE_MAX)
				{
					uint8_t* rtmp;

					plen = pkt.msglen + QSMD_HEADER_SIZE;
					rtmp = (uint8_t*)qsc_memutils_realloc(rbuf, plen);

					if (rtmp == NULL)
					{
						qsmd_log_write(qsmd_messages_allocate_fail, cadd);
						break;
					}

					{
						rbuf = rtmp;
						capacity = plen;
						mlen = (qsmd_transport_receive(&pprcv->pcns->target, rbuf + QSMD_HEADER_SIZE, plen - QSMD_HEADER_SIZE, frame_start) == true) ? plen : 0U;

						if (mlen == plen)
						{
							qsmd_packet_header_deserialize(rbuf, &pkt);
							pkt.pmessage = rbuf + QSMD_HEADER_SIZE;

							if (pkt.flag == qsmd_flag_encrypted_message)
							{
								uint8_t* rmsg;

								if (pkt.msglen <= QSMD_MACTAG_SIZE)
								{
									qsmd_log_write(qsmd_messages_receive_fail, cadd);
									break;
								}

								slen = pkt.msglen - QSMD_MACTAG_SIZE;
								rmsg = (uint8_t*)qsc_memutils_malloc(slen);

								if (rmsg != NULL)
								{
									qsc_memutils_clear(rmsg, slen);
									qerr = qsmd_packet_decrypt(pprcv->pcns, rmsg, &mlen, &pkt);

									if (qerr == qsmd_error_none)
									{
										pprcv->callback(pprcv->pcns, rmsg, mlen);
									}
									else
									{
										/* close the connection on authentication failure */
										qsmd_log_write(qsmd_messages_decryption_fail, cadd);
										qsc_memutils_secure_erase(rmsg, slen);
										qsc_memutils_alloc_free(rmsg);
										break;
									}

									qsc_memutils_secure_erase(rmsg, slen);
									qsc_memutils_alloc_free(rmsg);
								}
								else
								{
									/* close the connection on memory allocation failure */
									qsmd_log_write(qsmd_messages_allocate_fail, cadd);
									break;
								}
							}
							else if (pkt.flag == qsmd_flag_general_error_condition)
							{
								if (qsmd_decrypt_error_message(&qerr, pprcv->pcns, rbuf) == true)
								{
									qsmd_log_system_error(qerr);
								}

								break;
							}
#if defined(QSMD_ASYMMETRIC_RATCHET)
							else if (pkt.flag == qsmd_flag_symmetric_ratchet_request)
							{
								if (ratchet_dispatch(pprcv->pcns, &pkt) == false)
								{
									qsmd_log_write(qsmd_messages_symmetric_ratchet, (const char*)pprcv->pcns->target.address);
									break;
								}
							}
							else if (pkt.flag == qsmd_flag_asymmetric_ratchet_request)
							{
								if (ratchet_dispatch(pprcv->pcns, &pkt) == false)
								{
									qsmd_log_write(qsmd_messages_asymmetric_ratchet, (const char*)pprcv->pcns->target.address);
									break;
								}
							}
							else if (pkt.flag == qsmd_flag_asymmetric_ratchet_response)
							{
								if (ratchet_dispatch(pprcv->pcns, &pkt) == false)
								{
									qsmd_log_write(qsmd_messages_asymmetric_ratchet, (const char*)pprcv->pcns->target.address);
									break;
								}
							}
#else
							else if (pkt.flag == qsmd_flag_symmetric_ratchet_request || pkt.flag == qsmd_flag_asymmetric_ratchet_request ||
								pkt.flag == qsmd_flag_asymmetric_ratchet_response)
							{
								pprcv->pcns->exflag = qsmd_flag_none;
								(void)qsc_socket_shut_down(&pprcv->pcns->target, qsc_socket_shut_down_flag_both);
								break;
							}
#endif
							else
							{
								qsmd_log_write(qsmd_messages_receive_fail, cadd);
								break;
							}
						}
						else
						{
							qsmd_log_write(qsmd_messages_receive_fail, cadd);
							break;
						}
					}
				}
				else
				{
					/* close the connection on memory allocation failure */
					qsmd_log_write(qsmd_messages_allocate_fail, cadd);
					break;
				}
			}
			else
			{
				qsmd_log_write(qsmd_messages_receive_fail, cadd);
				break;
			}
			
			qsc_memutils_secure_erase(rbuf, capacity);
		}

		qsc_memutils_secure_erase(rbuf, capacity);
		qsc_memutils_alloc_free(rbuf);
	}
	else
	{
		qsmd_log_write(qsmd_messages_allocate_fail, cadd);
	}

	(void)qsc_socket_shut_down(&pprcv->pcns->target, qsc_socket_shut_down_flag_both);
}

/*! \brief Receive and process frames on the listener receiver thread.
* \param prcv: Borrowed listener receiver context, retained until worker join.
*/
static void listener_receive_loop(listener_receiver_state* prcv)
{
	QSMD_ASSERT(prcv != NULL);

	qsmd_network_packet pkt = { 0 };
	char cadd[QSC_SOCKET_ADDRESS_MAX_SIZE] = { 0 };
	uint8_t* rbuf;
	size_t mlen;
	size_t plen;
	size_t capacity;
	uint64_t frame_start;
	size_t slen;
	qsmd_errors qerr;

	qsc_memutils_copy(cadd, (const char*)prcv->pcns->target.address, sizeof(cadd));

	capacity = QSMD_HEADER_SIZE;
	rbuf = (uint8_t*)qsc_memutils_malloc(capacity);

	if (rbuf != NULL)
	{
		while (prcv->pcns->target.connection_status == qsc_socket_state_connected)
		{
			mlen = 0U;
			slen = 0U;
			qsc_memutils_clear(rbuf, QSMD_HEADER_SIZE);

			plen = qsmd_transport_header(&prcv->pcns->target, rbuf, &frame_start);

			if (plen == QSMD_HEADER_SIZE)
			{
				qsmd_packet_header_deserialize(rbuf, &pkt);

				if (pkt.msglen > 0U && pkt.msglen <= QSMD_MESSAGE_MAX)
				{
					uint8_t* rtmp;

					plen = pkt.msglen + QSMD_HEADER_SIZE;
					rtmp = (uint8_t*)qsc_memutils_realloc(rbuf, plen);

					if (rtmp == NULL)
					{
						qsmd_log_write(qsmd_messages_allocate_fail, cadd);
						break;
					}

					{
						rbuf = rtmp;
						capacity = plen;
						mlen = (qsmd_transport_receive(&prcv->pcns->target, rbuf + QSMD_HEADER_SIZE, plen - QSMD_HEADER_SIZE, frame_start) == true) ? plen : 0U;

						if (mlen == plen)
						{
							qsmd_packet_header_deserialize(rbuf, &pkt);
							pkt.pmessage = rbuf + QSMD_HEADER_SIZE;

							if (pkt.flag == qsmd_flag_encrypted_message)
							{
								uint8_t* rmsg;

								if (pkt.msglen <= QSMD_MACTAG_SIZE)
								{
									qsmd_log_write(qsmd_messages_receive_fail, cadd);
									break;
								}

								slen = pkt.msglen - QSMD_MACTAG_SIZE;
								rmsg = (uint8_t*)qsc_memutils_malloc(slen);

								if (rmsg != NULL)
								{
									qsc_memutils_clear(rmsg, slen);
									qerr = qsmd_packet_decrypt(prcv->pcns, rmsg, &mlen, &pkt);

									if (qerr == qsmd_error_none)
									{
										prcv->callback(prcv->pcns, rmsg, mlen);
									}
									else
									{
										/* close the connection on authentication failure */
										qsmd_log_write(qsmd_messages_decryption_fail, cadd);
										qsc_memutils_secure_erase(rmsg, slen);
										qsc_memutils_alloc_free(rmsg);
										break;
									}

									qsc_memutils_secure_erase(rmsg, slen);
									qsc_memutils_alloc_free(rmsg);
								}
								else
								{
									/* close the connection on memory allocation failure */
									qsmd_log_write(qsmd_messages_allocate_fail, cadd);
									break;
								}
							}
							else if (pkt.flag == qsmd_flag_general_error_condition)
							{
								if (qsmd_decrypt_error_message(&qerr, prcv->pcns, rbuf) == true)
								{
									qsmd_log_system_error(qerr);
								}

								break;
							}
#if defined(QSMD_ASYMMETRIC_RATCHET)
							else if (pkt.flag == qsmd_flag_symmetric_ratchet_request)
							{
								if (ratchet_dispatch(prcv->pcns, &pkt) == false)
								{
									qsmd_log_write(qsmd_messages_ratchet_failure, (const char*)prcv->pcns->target.address);
									break;
								}
							}
							else if (pkt.flag == qsmd_flag_asymmetric_ratchet_request)
							{
								if (ratchet_dispatch(prcv->pcns, &pkt) == false)
								{
									qsmd_log_write(qsmd_messages_ratchet_failure, (const char*)prcv->pcns->target.address);
									break;
								}
							}
							else if (pkt.flag == qsmd_flag_asymmetric_ratchet_response)
							{
								if (ratchet_dispatch(prcv->pcns, &pkt) == false)
								{
									qsmd_log_write(qsmd_messages_ratchet_failure, (const char*)prcv->pcns->target.address);
									break;
								}
							}
#else
							else if (pkt.flag == qsmd_flag_symmetric_ratchet_request || pkt.flag == qsmd_flag_asymmetric_ratchet_request ||
								pkt.flag == qsmd_flag_asymmetric_ratchet_response)
							{
								prcv->pcns->exflag = qsmd_flag_none;
								(void)qsc_socket_shut_down(&prcv->pcns->target, qsc_socket_shut_down_flag_both);
								break;
							}
#endif
							else
							{
								qsmd_log_write(qsmd_messages_receive_fail, cadd);
								break;
							}
						}
						else
						{
							qsmd_log_write(qsmd_messages_receive_fail, cadd);
							break;
						}

						qsc_memutils_secure_erase(rbuf, capacity);
					}
				}
				else
				{
					/* close the connection on memory allocation failure */
					qsmd_log_write(qsmd_messages_allocate_fail, cadd);
					break;
				}
			}
			else
			{
				qsmd_log_write(qsmd_messages_receive_fail, cadd);
				break;
			}
		}

		qsc_memutils_secure_erase(rbuf, capacity);
		qsc_memutils_alloc_free(rbuf);
	}
	else
	{
		qsmd_log_write(qsmd_messages_allocate_fail, cadd);
	}

	(void)qsc_socket_shut_down(&prcv->pcns->target, qsc_socket_shut_down_flag_both);
}

/*! \brief Dispatch the listener receiver thread entry.
* \param state: Borrowed listener thread arguments.
*/
static void listener_receive_loop_wrapper(void* state)
{
	listener_receive_loop_args* args = (listener_receive_loop_args*)state;

	if (args != NULL)
	{
		listener_receive_loop(args->prcv);
	}
}

/*! \brief Perform responder key exchange and manage the session callbacks.
* \param kset: Borrowed signing identity.
* \param prcv: Borrowed listener receiver context.
* \param send_func: Borrowed application send callback; must return cooperatively.
* \param key_query: Borrowed trusted peer-key lookup callback for the handshake.
* \return Protocol status; nonzero on failure.
*/
static qsmd_errors listener_duplex_start(const qsmd_server_signature_key* kset, 
	listener_receiver_state* prcv, 
	void (*send_func)(qsmd_connection_state*),
	bool (*key_query)(uint8_t* rvkey, const uint8_t* pkid))
{
	QSMD_ASSERT(kset != NULL);
	QSMD_ASSERT(prcv != NULL);
	QSMD_ASSERT(send_func != NULL);

	listener_receive_loop_args largs = { 0 };
	qsmd_kex_duplex_server_state* pkss;
	qsc_thread trcv;
	qsmd_errors qerr;

	qerr = qsmd_error_memory_allocation;
	pkss = (qsmd_kex_duplex_server_state*)qsc_memutils_malloc(sizeof(qsmd_kex_duplex_server_state));

	if (pkss != NULL)
	{
		qsc_memutils_clear((uint8_t*)pkss, sizeof(qsmd_kex_duplex_server_state));

		/* initialize the kex */
		listener_duplex_state_initialize(pkss, prcv, kset, key_query);
		qerr = qsmd_kex_duplex_server_key_exchange(pkss, prcv->pcns);

#if defined(QSMD_ASYMMETRIC_RATCHET)
		/* store the local signing key and the remote verify key for asymmetyric ratchet option */
		qsc_memutils_copy(prcv->pcns->sigkey, kset->sigkey, QSMD_ASYMMETRIC_SIGNING_KEY_SIZE);
		qsc_memutils_copy(prcv->pcns->verkey, pkss->rverkey, QSMD_ASYMMETRIC_VERIFY_KEY_SIZE);
#endif

		qsc_memutils_secure_erase((uint8_t*)pkss, sizeof(qsmd_kex_duplex_server_state));
		qsc_memutils_alloc_free(pkss);
		pkss = NULL;

		if (qerr == qsmd_error_none)
		{
#if defined(QSMD_ASYMMETRIC_RATCHET)
			prcv->pcns->txlock = qsc_async_mutex_create();
#endif
			/* initialize the receiver loop on a new thread */
			largs.prcv = prcv;
#if defined(QSMD_ASYMMETRIC_RATCHET)
			trcv = (prcv->pcns->txlock != NULL) ? qsc_async_thread_create(&listener_receive_loop_wrapper, &largs) : 0;
#else
			trcv = qsc_async_thread_create(&listener_receive_loop_wrapper, &largs);
#endif

			if (trcv != 0)
			{
				/* Keep receiver state alive until the worker has exited. */
				send_func(prcv->pcns);
				(void)qsc_socket_shut_down(&prcv->pcns->target, qsc_socket_shut_down_flag_both);
				qsc_async_thread_wait(trcv);
			}
			else
			{
				qerr = qsmd_error_memory_allocation;
				qsmd_log_message(qsmd_messages_allocate_fail);
			}

#if defined(QSMD_ASYMMETRIC_RATCHET)
			qsc_memutils_secure_erase(prcv->pcns->sigkey, QSMD_ASYMMETRIC_SIGNING_KEY_SIZE);
			qsc_memutils_secure_erase(prcv->pcns->verkey, QSMD_ASYMMETRIC_VERIFY_KEY_SIZE);
			if (prcv->pcns->txlock != NULL)
			{
				qsc_async_mutex_destroy(prcv->pcns->txlock);
				prcv->pcns->txlock = NULL;
			}
#endif
		}
	}

	return qerr;
}
/** \endcond */

/* Public Functions */

/* The Signal ratchet system:
* Signal forwards a set of public cipher keys from the server to client.
* The client uses a public key to encrypt a shared secret and forward the cipher-text to the server.
* The server decrypts the cipher-text, and both client and server use the secret to re-key a symmetric cipher,
* used to encrypt/decrypt text and files.
* This system is very 'top heavy'. 
* It requires the client and server to cache large asymmetric public/private keys,
* changes the key frequently (per message), and large transfers of asymmetric key chains.
* When a server connects to multiple clients, it must track which key-set belongs to which client,
* cache multiple keys while waiting for cipher-text response, scan cached keys for time-outs,
* and generate and send large sets of keys to clients.
* 
* To make this a more efficient model, asymmetric keys should only be cached for as long as they are needed;
* they are created, transmitted, deployed, and the memory released. 
* The symmetric cipher keys can still be replaced, either periodically or with every message, 
* and a periodic injection of entropy with an asymmetric exchange, that can be triggered by the application,
* ex. exceeding a bandwidth count, or per session or even per message, triggers exchange and injection.
* Previous keys can still be protected by running keccak permute on a persistant key state, and using that to
* re-key the symmetric ciphers (possibly with a salt sent over the encrypted channel).
* This will still require key tracking when dealing with server/client, but keys are removed as soon as they are used,
* in a variable collection (item|tag: find/add/remove).
* In a p2p configuration, clients can each sign their piece of the exchange, public key and cipher-text, 
* and no need to track keys as calls are receive-waiting and can be executed in one function.
*/

#if defined(QSMD_ASYMMETRIC_RATCHET)
#if !defined(QSMD_SYNC_FRAGMENTED)
/*! \brief Transmit the existing asymmetric ratchet exchange at the authorized barrier.
* \param cns: Exclusive established session.
* \param started: Active transaction stopwatch origin; zero for legacy operation.
* \return True on complete request transmission; false on failure.
*/
static bool qsmd_send_asymmetric_ratchet_request_internal(qsmd_connection_state* cns, uint64_t started)
{
	QSMD_ASSERT(cns != NULL);

	bool res;
	
	res = false;

	if (cns != NULL && cns->txlock != NULL && QSMD_ASYMMETRIC_RATCHET_REQUEST_MESSAGE_SIZE <= QSMD_MESSAGE_MAX)
	{
		qsmd_network_packet pkt = { 0 };
		uint8_t khash[QSMD_HASH_SIZE] = { 0U };
		uint8_t pmsg[QSMD_ASYMMETRIC_SIGNATURE_SIZE + QSMD_HASH_SIZE + QSMD_ASYMMETRIC_ENCAPSULATION_KEY_SIZE] = { 0U };
		uint8_t spct[QSMD_ASYMMETRIC_RATCHET_REQUEST_PACKET_SIZE] = { 0U };
		size_t mlen;
		size_t smlen;
		size_t slen;

		qsc_async_mutex_lock(cns->txlock);

		if (cns->exflag != qsmd_flag_session_established || asymmetric_ratchet_pending(cns) == true)
		{
			qsc_async_mutex_unlock(cns->txlock);
			return false;
		}

		cns->txseq += 1U;
		pkt.pmessage = spct + QSMD_HEADER_SIZE;
		pkt.flag = qsmd_flag_asymmetric_ratchet_request;
		pkt.msglen = QSMD_ASYMMETRIC_RATCHET_REQUEST_MESSAGE_SIZE;
		pkt.sequence = cns->txseq;
#if defined(QSMD_RATCHET_SYNC_EXPERIMENTAL) || defined(QSMD_RATCHET_SYNC_INTEGRATION)
		qsmd_packet_set_utc_time(&pkt);
#endif


		qsmd_packet_header_serialize(&pkt, spct);
		mlen = QSMD_HEADER_SIZE;

		/* generate the asymmetric cipher keypair */
		if (qsmd_cipher_generate_keypair(cns->enckey, cns->deckey, qsc_acp_generate) == false || asymmetric_ratchet_pending(cns) == false)
		{
			cns->exflag = qsmd_flag_none;
			qsc_memutils_secure_erase(cns->deckey, sizeof(cns->deckey));
			qsc_memutils_clear(cns->enckey, sizeof(cns->enckey));
			qsc_async_mutex_unlock(cns->txlock);
			qsc_memutils_secure_erase(khash, sizeof(khash));
			qsc_memutils_secure_erase(pmsg, sizeof(pmsg));
			qsc_memutils_secure_erase(spct, sizeof(spct));
			return false;
		}

		/* hash the public key */
		qsc_sha3_compute512(khash, cns->enckey, QSMD_ASYMMETRIC_ENCAPSULATION_KEY_SIZE);

		/* sign the hash */
		smlen = 0U;
		if (qsmd_signature_sign(pmsg, &smlen, khash, sizeof(khash), cns->sigkey, qsc_acp_generate) == false || smlen != QSMD_ASYMMETRIC_SIGNATURE_SIZE + QSMD_HASH_SIZE)
		{
			cns->exflag = qsmd_flag_none;
			qsc_memutils_secure_erase(cns->deckey, sizeof(cns->deckey));
			qsc_memutils_clear(cns->enckey, sizeof(cns->enckey));
			qsc_async_mutex_unlock(cns->txlock);
			qsc_memutils_secure_erase(khash, sizeof(khash));
			qsc_memutils_secure_erase(pmsg, sizeof(pmsg));
			qsc_memutils_secure_erase(spct, sizeof(spct));
			return false;
		}
		mlen += smlen;

		/* copy the key to the message */
		qsc_memutils_copy(pmsg + smlen, cns->enckey, QSMD_ASYMMETRIC_ENCAPSULATION_KEY_SIZE);
		mlen += QSMD_ASYMMETRIC_ENCAPSULATION_KEY_SIZE;

		/* encrypt the message */
		qsc_rcs_set_associated(&cns->txcpr, spct, QSMD_HEADER_SIZE);
		if (qsc_rcs_transform(&cns->txcpr, pkt.pmessage, pmsg, sizeof(pmsg)) == false)
		{
			cns->exflag = qsmd_flag_none;
			qsc_memutils_secure_erase(cns->deckey, sizeof(cns->deckey));
			qsc_memutils_clear(cns->enckey, sizeof(cns->enckey));
			qsc_async_mutex_unlock(cns->txlock);
			qsc_memutils_secure_erase(khash, sizeof(khash));
			qsc_memutils_secure_erase(pmsg, sizeof(pmsg));
			qsc_memutils_secure_erase(spct, sizeof(spct));
			return false;
		}
		mlen += QSMD_MACTAG_SIZE;

		/* send the ratchet request */
		slen = qsmd_sync_send_all(&cns->target, spct, mlen, qsc_socket_send_flag_none, started);

		if (slen == mlen)
		{
			res = true;
		}
		else
		{
			cns->exflag = qsmd_flag_none;
			qsc_memutils_secure_erase(cns->deckey, sizeof(cns->deckey));
			qsc_memutils_clear(cns->enckey, sizeof(cns->enckey));
			(void)qsc_socket_shut_down(&cns->target, qsc_socket_shut_down_flag_both);
		}

		qsc_async_mutex_unlock(cns->txlock);

		qsc_memutils_secure_erase(khash, sizeof(khash));
		qsc_memutils_secure_erase(pmsg, sizeof(pmsg));
		qsc_memutils_secure_erase(spct, sizeof(spct));
	}

	return res;
}


#endif

/*! \brief Send a legacy asymmetric ratchet request with quiescent peer traffic.
* \param cns: Borrowed established legacy session; caller must own transmit ordering.
* \return True on successful send; false on failure, or in a synchronized revision where sync_request is required.
*/
bool qsmd_duplex_send_asymmetric_ratchet_request(qsmd_connection_state* cns)
{
#if defined(QSMD_RATCHET_SYNC_INTEGRATION)
	(void)cns;
	return false;
#else
	return qsmd_send_asymmetric_ratchet_request_internal(cns, 0U);
#endif
}
#endif

/*! \brief Transmit the existing symmetric ratchet exchange at the authorized barrier.
* \param cns: Exclusive established session.
* \param started: Active transaction stopwatch origin; zero for legacy operation.
* \return True on complete request transmission; false on failure.
*/
static bool qsmd_send_symmetric_ratchet_request_internal(qsmd_connection_state* cns, uint64_t started)
{
	QSMD_ASSERT(cns != NULL);

#if defined(QSMD_ASYMMETRIC_RATCHET)

	size_t plen;
	size_t slen;
	bool res;
	
	res = false;

	if (cns != NULL && cns->txlock != NULL)
	{
		qsmd_network_packet pkt = { 0 };
		uint8_t pmsg[QSMD_RTOK_SIZE + QSMD_MACTAG_SIZE] = { 0U };
		uint8_t rkey[QSMD_RTOK_SIZE] = { 0U };

		qsc_async_mutex_lock(cns->txlock);

		/* generate the token key */
		if (cns->exflag == qsmd_flag_session_established && asymmetric_ratchet_pending(cns) == false &&
			qsc_acp_generate(rkey, sizeof(rkey)) == true)
		{
			uint8_t shdr[QSMD_HEADER_SIZE] = { 0U };
			uint8_t spct[QSMD_HEADER_SIZE + QSMD_RTOK_SIZE + QSMD_MACTAG_SIZE] = { 0U };

			cns->txseq += 1U;
			pkt.pmessage = pmsg;
			pkt.flag = qsmd_flag_symmetric_ratchet_request;
			pkt.msglen = QSMD_RTOK_SIZE + QSMD_MACTAG_SIZE;
			pkt.sequence = cns->txseq;
#if defined(QSMD_RATCHET_SYNC_EXPERIMENTAL) || defined(QSMD_RATCHET_SYNC_INTEGRATION)
			qsmd_packet_set_utc_time(&pkt);
#endif


			/* serialize the header and add it to the ciphers associated data */
			qsmd_packet_header_serialize(&pkt, shdr);
			qsc_rcs_set_associated(&cns->txcpr, shdr, QSMD_HEADER_SIZE);
			/* encrypt the message */
			if (qsc_rcs_transform(&cns->txcpr, pkt.pmessage, rkey, sizeof(rkey)) == false)
			{
				cns->exflag = qsmd_flag_none;
				qsc_memutils_secure_erase(rkey, sizeof(rkey));
				qsc_memutils_secure_erase(pmsg, sizeof(pmsg));
				qsc_async_mutex_unlock(cns->txlock);
				return false;
			}

			/* convert the packet to bytes */
			plen = qsmd_packet_to_stream(&pkt, spct);

			/* send the ratchet request */
			slen = qsmd_sync_send_all(&cns->target, spct, plen, qsc_socket_send_flag_none, started);

			if (slen == plen)
			{
				symmetric_ratchet(cns, rkey, sizeof(rkey));
				res = true;
			}
			else
			{
				cns->exflag = qsmd_flag_none;
				(void)qsc_socket_shut_down(&cns->target, qsc_socket_shut_down_flag_both);
			}

			qsc_memutils_secure_erase(shdr, sizeof(shdr));
			qsc_memutils_secure_erase(spct, sizeof(spct));
		}

		qsc_memutils_secure_erase(pmsg, sizeof(pmsg));
		qsc_memutils_secure_erase(rkey, sizeof(rkey));
		qsc_async_mutex_unlock(cns->txlock);
	}

	return res;
#else
	(void)cns;
	(void)started;
	return false;
#endif
}


/*! \brief Send a legacy symmetric ratchet request with quiescent peer traffic.
* \param cns: Borrowed established legacy session; caller must own transmit ordering.
* \return True on successful send; false on failure, or in a synchronized revision where sync_request is required.
*/
bool qsmd_duplex_send_symmetric_ratchet_request(qsmd_connection_state* cns)
{
#if defined(QSMD_RATCHET_SYNC_INTEGRATION)
	(void)cns;
	return false;
#else
	return qsmd_send_symmetric_ratchet_request_internal(cns, 0U);
#endif
}
/**
 * \brief Connect to a remote host over IPv4 and perform the Duplex key exchange.
 *
 * \details
 * This function establishes a connection to a remote host using its IPv4 address and initiates the Duplex
 * key exchange protocol. The Duplex protocol enables mutual authentication and a bidirectional key exchange,
 * setting up a secure two-way communication channel. Upon successful connection, the provided callback functions
 * handle message transmission and reception.
 *
 * \param kset [const] A pointer to the client's private signature key used for signing messages.
 * \param rverkey [const] A pointer to the remote client's public signature verification key used for validating signatures.
 * \param address [const] A pointer to the IPv4 address information structure of the remote server.
 * \param port The QSMD application port number (typically defined by QSMD_CLIENT_PORT).
 * \param send_func A pointer to the send callback function responsible for transmitting messages.
 * \param receive_callback A pointer to the receive callback function used to process incoming data.
 *
 * \return Returns a value of type \c qsmd_errors indicating the success or failure of the connection and key exchange.
 */
qsmd_errors qsmd_client_duplex_connect_ipv4(const qsmd_server_signature_key* kset, 
	const qsmd_client_verification_key* rverkey, 
	const qsc_ipinfo_ipv4_address* address, uint16_t port,
	void (*send_func)(qsmd_connection_state*), 
	void (*receive_callback)(qsmd_connection_state*, const uint8_t*, size_t))
{
#if defined(QSMD_RATCHET_SYNC_INTEGRATION)
	/* Raw legacy callbacks bypass the exclusive synchronized session owner. */
	return qsmd_error_invalid_request;
#endif
	QSMD_ASSERT(kset != NULL);
	QSMD_ASSERT(rverkey != NULL);
	QSMD_ASSERT(send_func != NULL);
	QSMD_ASSERT(send_func != NULL);
	QSMD_ASSERT(receive_callback != NULL);

	qsmd_kex_duplex_client_state* kcs;
	client_receiver_state* prcv;
	qsc_thread trcv;
	qsc_socket_exceptions serr;
	qsmd_errors qerr;

	kcs = NULL;
	prcv = NULL;
	if (kset != NULL && (kset->expiration == 0U || kset->expiration < qsc_timestamp_datetime_utc()))
	{
		return qsmd_error_key_expired;
	}

	if (kset != NULL && qsc_intutils_verify((const uint8_t*)kset->config, (const uint8_t*)QSMD_CONFIG_STRING, QSMD_CONFIG_SIZE) != 0)
	{
		return qsmd_error_unknown_protocol;
	}

	if (rverkey != NULL && (rverkey->expiration == 0U || rverkey->expiration < qsc_timestamp_datetime_utc()))
	{
		return qsmd_error_key_expired;
	}

	if (rverkey != NULL && qsc_intutils_verify((const uint8_t*)rverkey->config, (const uint8_t*)QSMD_CONFIG_STRING, QSMD_CONFIG_SIZE) != 0)
	{
		return qsmd_error_unknown_protocol;
	}

	qsmd_logger_initialize(NULL);

	if (kset != NULL && rverkey != NULL && address != NULL && send_func != NULL && receive_callback != NULL)
	{
		kcs = (qsmd_kex_duplex_client_state*)qsc_memutils_malloc(sizeof(qsmd_kex_duplex_client_state));

		if (kcs != NULL)
		{
			prcv = (client_receiver_state*)qsc_memutils_malloc(sizeof(client_receiver_state));

			if (prcv != NULL)
			{
				qsc_memutils_clear(kcs, sizeof(qsmd_kex_duplex_client_state));
				qsc_memutils_clear(prcv, sizeof(client_receiver_state));

				prcv->pcns = (qsmd_connection_state*)qsc_memutils_malloc(sizeof(qsmd_connection_state));

				if (prcv->pcns != NULL)
				{
					qsc_memutils_clear(prcv->pcns, sizeof(qsmd_connection_state));
					prcv->callback = receive_callback;
					qsc_socket_client_initialize(&prcv->pcns->target);

					serr = qsc_socket_client_connect_ipv4(&prcv->pcns->target, address, port);

					if (serr == qsc_socket_exception_success)
					{
						/* initialize the client */
						client_duplex_state_initialize(kcs, prcv->pcns, kset, rverkey);
						/* perform the simplex key exchange */
						qerr = qsmd_kex_duplex_client_key_exchange(kcs, prcv->pcns);
						/* clear the kex state */
						qsc_memutils_secure_erase(kcs, sizeof(qsmd_kex_duplex_client_state));
						qsc_memutils_alloc_free(kcs);
						kcs = NULL;

						if (qerr == qsmd_error_none)
						{
#if defined(QSMD_ASYMMETRIC_RATCHET)
							/* store the local signing key and the remote verify key for asymmetyric ratchet option */
							qsc_memutils_copy(prcv->pcns->sigkey, kset->sigkey, QSMD_ASYMMETRIC_SIGNING_KEY_SIZE);
							qsc_memutils_copy(prcv->pcns->verkey, rverkey->verkey, QSMD_ASYMMETRIC_VERIFY_KEY_SIZE);
							prcv->pcns->txlock = qsc_async_mutex_create();
#endif
							/* start the receive loop on a new thread */
#if defined(QSMD_ASYMMETRIC_RATCHET)
							trcv = (prcv->pcns->txlock != NULL) ? qsc_async_thread_create(&client_receive_loop, prcv) : 0;
#else
							trcv = qsc_async_thread_create(&client_receive_loop, prcv);
#endif

							if (trcv != 0)
							{
								send_func(prcv->pcns);
								(void)qsc_socket_shut_down(&prcv->pcns->target, qsc_socket_shut_down_flag_both);
								qsc_async_thread_wait(trcv);
							}
							else
							{
								qerr = qsmd_error_memory_allocation;
								qsmd_log_message(qsmd_messages_allocate_fail);
							}

#if defined(QSMD_ASYMMETRIC_RATCHET)
							if (prcv->pcns->txlock != NULL)
							{
								qsc_async_mutex_destroy(prcv->pcns->txlock);
								prcv->pcns->txlock = NULL;
							}
							qsc_memutils_secure_erase(prcv->pcns->sigkey, QSMD_ASYMMETRIC_SIGNING_KEY_SIZE);
							qsc_memutils_secure_erase(prcv->pcns->verkey, QSMD_ASYMMETRIC_VERIFY_KEY_SIZE);
#endif
						}
						else
						{
							qsmd_log_write(qsmd_messages_kex_fail, (const char*)prcv->pcns->target.address);
							qerr = qsmd_error_exchange_failure;
						}
					}
					else
					{
						/* dispose of the state */
						qsmd_log_write(qsmd_messages_kex_fail, (const char*)prcv->pcns->target.address);
						qerr = qsmd_error_connection_failure;
					}

					client_connection_dispose(prcv);
					qsc_memutils_secure_erase((uint8_t*)prcv->pcns, sizeof(qsmd_connection_state));
					qsc_memutils_alloc_free(prcv->pcns);
					prcv->pcns = NULL;
				}
				else
				{
					qsmd_log_message(qsmd_messages_allocate_fail);
					qerr = qsmd_error_memory_allocation;
				}

				qsc_memutils_alloc_free(prcv);
				prcv = NULL;
			}
			else
			{
				qsmd_log_message(qsmd_messages_allocate_fail);
				qerr = qsmd_error_memory_allocation;
			}

			if (kcs != NULL)
			{
				qsc_memutils_alloc_free(kcs);
				kcs = NULL;
			}
		}
		else
		{
			qsmd_log_message(qsmd_messages_allocate_fail);
			qerr = qsmd_error_memory_allocation;
		}
	}
	else
	{
		qsmd_log_message(qsmd_messages_invalid_request);
		qerr = qsmd_error_invalid_input;
	}


	return qerr;
}

/**
 * \brief Connect to a remote host over IPv6 and perform the Duplex key exchange.
 *
 * \details
 * This function establishes a connection to a remote host using its IPv6 address and initiates the Duplex
 * key exchange protocol. The Duplex protocol provides mutual authentication and secure bidirectional communication.
 * Upon connection, the designated callback functions are invoked to manage the data transmission and reception.
 *
 * \param kset [const] A pointer to the client's private signature key used for signing messages.
 * \param rverkey [const] A pointer to the remote client's public signature verification key.
 * \param address [const] A pointer to the IPv6 address information structure of the remote server.
 * \param port The QSMD application port number (typically defined by QSMD_CLIENT_PORT).
 * \param send_func A pointer to the send callback function responsible for message transmission.
 * \param receive_callback A pointer to the receive callback function used to process incoming data.
 *
 * \return Returns a value of type \c qsmd_errors indicating the result of the connection and key exchange operation.
 */
qsmd_errors qsmd_client_duplex_connect_ipv6(const qsmd_server_signature_key* kset, 
	const qsmd_client_verification_key* rverkey,
	const qsc_ipinfo_ipv6_address* address, uint16_t port,
	void (*send_func)(qsmd_connection_state*),
	void (*receive_callback)(qsmd_connection_state*, const uint8_t*, size_t))
{
#if defined(QSMD_RATCHET_SYNC_INTEGRATION)
	/* Raw legacy callbacks bypass the exclusive synchronized session owner. */
	return qsmd_error_invalid_request;
#endif
	QSMD_ASSERT(kset != NULL);
	QSMD_ASSERT(rverkey != NULL);
	QSMD_ASSERT(send_func != NULL);
	QSMD_ASSERT(send_func != NULL);
	QSMD_ASSERT(receive_callback != NULL);

	qsmd_kex_duplex_client_state* kcs;
	client_receiver_state* prcv;
	qsc_thread trcv;
	qsc_socket_exceptions serr;
	qsmd_errors qerr;

	kcs = NULL;
	prcv = NULL;
	if (kset != NULL && (kset->expiration == 0U || kset->expiration < qsc_timestamp_datetime_utc()))
	{
		return qsmd_error_key_expired;
	}

	if (kset != NULL && qsc_intutils_verify((const uint8_t*)kset->config, (const uint8_t*)QSMD_CONFIG_STRING, QSMD_CONFIG_SIZE) != 0)
	{
		return qsmd_error_unknown_protocol;
	}

	if (rverkey != NULL && (rverkey->expiration == 0U || rverkey->expiration < qsc_timestamp_datetime_utc()))
	{
		return qsmd_error_key_expired;
	}

	if (rverkey != NULL && qsc_intutils_verify((const uint8_t*)rverkey->config, (const uint8_t*)QSMD_CONFIG_STRING, QSMD_CONFIG_SIZE) != 0)
	{
		return qsmd_error_unknown_protocol;
	}

	qsmd_logger_initialize(NULL);

	if (kset != NULL && rverkey != NULL && address != NULL && send_func != NULL && receive_callback != NULL)
	{
		kcs = (qsmd_kex_duplex_client_state*)qsc_memutils_malloc(sizeof(qsmd_kex_duplex_client_state));

		if (kcs != NULL)
		{
			prcv = (client_receiver_state*)qsc_memutils_malloc(sizeof(client_receiver_state));

			if (prcv != NULL)
			{
				qsc_memutils_clear(kcs, sizeof(qsmd_kex_duplex_client_state));
				qsc_memutils_clear(prcv, sizeof(client_receiver_state));

				prcv->pcns = (qsmd_connection_state*)qsc_memutils_malloc(sizeof(qsmd_connection_state));

				if (prcv->pcns != NULL)
				{
					qsc_memutils_clear(prcv->pcns, sizeof(qsmd_connection_state));
					prcv->callback = receive_callback;
					qsc_socket_client_initialize(&prcv->pcns->target);

					serr = qsc_socket_client_connect_ipv6(&prcv->pcns->target, address, port);

					if (serr == qsc_socket_exception_success)
					{
						/* initialize the client */
						client_duplex_state_initialize(kcs, prcv->pcns, kset, rverkey);
						/* perform the simplex key exchange */
						qerr = qsmd_kex_duplex_client_key_exchange(kcs, prcv->pcns);
						/* clear the kex state */
						qsc_memutils_secure_erase(kcs, sizeof(qsmd_kex_duplex_client_state));
						qsc_memutils_alloc_free(kcs);
						kcs = NULL;

						if (qerr == qsmd_error_none)
						{
#if defined(QSMD_ASYMMETRIC_RATCHET)
							/* store the local signing key and the remote verify key for asymmetyric ratchet option */
							qsc_memutils_copy(prcv->pcns->sigkey, kset->sigkey, QSMD_ASYMMETRIC_SIGNING_KEY_SIZE);
							qsc_memutils_copy(prcv->pcns->verkey, rverkey->verkey, QSMD_ASYMMETRIC_VERIFY_KEY_SIZE);
							prcv->pcns->txlock = qsc_async_mutex_create();
#endif
							/* start the receive loop on a new thread */
#if defined(QSMD_ASYMMETRIC_RATCHET)
							trcv = (prcv->pcns->txlock != NULL) ? qsc_async_thread_create(&client_receive_loop, prcv) : 0;
#else
							trcv = qsc_async_thread_create(&client_receive_loop, prcv);
#endif

							if (trcv != 0)
							{
								send_func(prcv->pcns);
								(void)qsc_socket_shut_down(&prcv->pcns->target, qsc_socket_shut_down_flag_both);
								qsc_async_thread_wait(trcv);
							}
							else
							{
								qerr = qsmd_error_memory_allocation;
								qsmd_log_message(qsmd_messages_allocate_fail);
							}

#if defined(QSMD_ASYMMETRIC_RATCHET)
							if (prcv->pcns->txlock != NULL)
							{
								qsc_async_mutex_destroy(prcv->pcns->txlock);
								prcv->pcns->txlock = NULL;
							}
							qsc_memutils_secure_erase(prcv->pcns->sigkey, QSMD_ASYMMETRIC_SIGNING_KEY_SIZE);
							qsc_memutils_secure_erase(prcv->pcns->verkey, QSMD_ASYMMETRIC_VERIFY_KEY_SIZE);
#endif
						}
						else
						{
							qsmd_log_write(qsmd_messages_kex_fail, (const char*)prcv->pcns->target.address);
							qerr = qsmd_error_exchange_failure;
						}
					}
					else
					{
						/* Report before disposing the peer address and socket. */
						qsmd_log_write(qsmd_messages_kex_fail, (const char*)prcv->pcns->target.address);
						qerr = qsmd_error_connection_failure;
					}

					client_connection_dispose(prcv);
					qsc_memutils_secure_erase((uint8_t*)prcv->pcns, sizeof(qsmd_connection_state));
					qsc_memutils_alloc_free(prcv->pcns);
					prcv->pcns = NULL;
				}
				else
				{
					qsmd_log_message(qsmd_messages_allocate_fail);
					qerr = qsmd_error_memory_allocation;
				}

				qsc_memutils_alloc_free(prcv);
				prcv = NULL;
			}
			else
			{
				qsmd_log_message(qsmd_messages_allocate_fail);
				qerr = qsmd_error_memory_allocation;
			}

			if (kcs != NULL)
			{
				qsc_memutils_alloc_free(kcs);
				kcs = NULL;
			}
		}
		else
		{
			qsmd_log_message(qsmd_messages_allocate_fail);
			qerr = qsmd_error_memory_allocation;
		}
	}
	else
	{
		qsmd_log_message(qsmd_messages_invalid_request);
		qerr = qsmd_error_invalid_input;
	}


	return qerr;
}

/**
 * \brief Start the server in Duplex mode over IPv4 and listen for a single host-to-host connection.
 *
 * \details
 * This function initiates a network listener on the IPv4 interface to accept an incoming connection for
 * the Duplex key exchange. The Duplex protocol facilitates mutual authentication and a bidirectional key exchange,
 * thereby establishing a secure communication channel. An additional key query callback is provided to identify
 * and retrieve the correct public key based on a received key identifier.
 *
 * \param kset [const] A pointer to the QSMD server signature key used for signing messages.
 * \param send_func A pointer to the send callback function responsible for transmitting messages.
 * \param receive_callback A pointer to the receive callback function used to process incoming client data.
 * \param key_query A pointer to a key-query function that, given the local responder identifier, returns the provisioned initiator verification key. The legacy wire request does not identify the initiator separately; the callback must enforce trust, expiry and revocation.
 *
 * \return Returns a value of type \c qsmd_errors representing the outcome of the listener initialization and key exchange.
 */
qsmd_errors qsmd_client_duplex_listen_ipv4(const qsmd_server_signature_key* kset, 
	void (*send_func)(qsmd_connection_state*), 
	void (*receive_callback)(qsmd_connection_state*, const uint8_t*, size_t), 
	bool (*key_query)(uint8_t* rvkey, const uint8_t* pkid))
{
#if defined(QSMD_RATCHET_SYNC_INTEGRATION)
	/* Raw legacy callbacks bypass the exclusive synchronized session owner. */
	return qsmd_error_invalid_request;
#endif
	QSMD_ASSERT(kset != NULL);
	QSMD_ASSERT(send_func != NULL);
	QSMD_ASSERT(receive_callback != NULL);

	qsc_ipinfo_ipv4_address addt = { 0 };
	listener_receiver_state* prcv;
	qsc_socket srvs;
	qsc_socket_exceptions serr;
	qsmd_errors qerr;

	if (kset != NULL && (kset->expiration == 0U || kset->expiration < qsc_timestamp_datetime_utc()))
	{
		return qsmd_error_key_expired;
	}

	if (kset != NULL && qsc_intutils_verify((const uint8_t*)kset->config, (const uint8_t*)QSMD_CONFIG_STRING, QSMD_CONFIG_SIZE) != 0)
	{
		return qsmd_error_unknown_protocol;
	}

	qsmd_logger_initialize(NULL);
	prcv = NULL;

	if (kset != NULL && send_func != NULL && receive_callback != NULL && key_query != NULL)
	{
		prcv = (listener_receiver_state*)qsc_memutils_malloc(sizeof(listener_receiver_state));

		if (prcv != NULL)
		{
			prcv->pcns = (qsmd_connection_state*)qsc_memutils_malloc(sizeof(qsmd_connection_state));

			if (prcv->pcns != NULL)
			{
				prcv->callback = receive_callback;
				qsc_memutils_clear((uint8_t*)prcv->pcns, sizeof(qsmd_connection_state));

				addt = qsc_ipinfo_ipv4_address_any();
				qsc_socket_server_initialize(&prcv->pcns->target);
				qsc_socket_server_initialize(&srvs);

				serr = qsc_socket_server_listen_ipv4(&srvs, &prcv->pcns->target, &addt, QSMD_CLIENT_PORT);

				if (serr == qsc_socket_exception_success)
				{
					qerr = listener_duplex_start(kset, prcv, send_func, key_query);
				}
				else
				{
					qsmd_log_message(qsmd_messages_connection_fail);
					qerr = qsmd_error_connection_failure;
				}

				qsmd_connection_close(prcv->pcns, qsmd_error_none, false);
				(void)qsc_socket_close_socket(&srvs);
				qsmd_connection_state_dispose(prcv->pcns);
				qsc_memutils_secure_erase((uint8_t*)prcv->pcns, sizeof(qsmd_connection_state));
				qsc_memutils_alloc_free(prcv->pcns);
				prcv->pcns = NULL;
			}
			else
			{
				qsmd_log_message(qsmd_messages_allocate_fail);
				qerr = qsmd_error_memory_allocation;
			}

			qsc_memutils_clear((uint8_t*)prcv, sizeof(listener_receiver_state));
			qsc_memutils_alloc_free(prcv);
			prcv = NULL;
		}
		else
		{
			qsmd_log_message(qsmd_messages_allocate_fail);
			qerr = qsmd_error_memory_allocation;
		}
	}
	else
	{
		qsmd_log_message(qsmd_messages_invalid_request);
		qerr = qsmd_error_invalid_input;
	}


	return qerr;
}

/**
 * \brief Start the server in Duplex mode over IPv6 and listen for a single host-to-host connection.
 *
 * \details
 * This function sets up a network listener on the IPv6 interface to accept an incoming connection for
 * the Duplex key exchange protocol. The Duplex protocol enables secure bidirectional communication through mutual
 * authentication and key exchange. A key query callback is provided to determine and return the correct public key
 * based on a given key identifier during the connection process.
 *
 * \param kset [const] A pointer to the QSMD server signature key used for signing messages.
 * \param send_func A pointer to the send callback function that handles outgoing message transmission.
 * \param receive_callback A pointer to the receive callback function used to process incoming data from the connected host.
 * \param key_query A pointer to a key-query function that returns the provisioned initiator verification key for the local responder identifier. The callback must enforce trust, expiry and revocation; the request does not carry a separate initiator identifier.
 *
 * \return Returns a value of type \c qsmd_errors indicating the status of the listener setup and key exchange operation.
 */
qsmd_errors qsmd_client_duplex_listen_ipv6(const qsmd_server_signature_key* kset, 
	void (*send_func)(qsmd_connection_state*),
	void (*receive_callback)(qsmd_connection_state*, const uint8_t*, size_t),
	bool (*key_query)(uint8_t* rvkey, const uint8_t* pkid))
{
#if defined(QSMD_RATCHET_SYNC_INTEGRATION)
	/* Raw legacy callbacks bypass the exclusive synchronized session owner. */
	return qsmd_error_invalid_request;
#endif
	QSMD_ASSERT(kset != NULL);
	QSMD_ASSERT(send_func != NULL);
	QSMD_ASSERT(receive_callback != NULL);

	qsc_ipinfo_ipv6_address addt = { 0 };
	listener_receiver_state* prcv;
	qsc_socket srvs;
	qsc_socket_exceptions serr;
	qsmd_errors qerr;

	if (kset != NULL && (kset->expiration == 0U || kset->expiration < qsc_timestamp_datetime_utc()))
	{
		return qsmd_error_key_expired;
	}

	if (kset != NULL && qsc_intutils_verify((const uint8_t*)kset->config, (const uint8_t*)QSMD_CONFIG_STRING, QSMD_CONFIG_SIZE) != 0)
	{
		return qsmd_error_unknown_protocol;
	}

	qsmd_logger_initialize(NULL);
	prcv = NULL;

	if (kset != NULL && send_func != NULL && receive_callback != NULL && key_query != NULL)
	{
		prcv = (listener_receiver_state*)qsc_memutils_malloc(sizeof(listener_receiver_state));

		if (prcv != NULL)
		{
			prcv->pcns = (qsmd_connection_state*)qsc_memutils_malloc(sizeof(qsmd_connection_state));

			if (prcv->pcns != NULL)
			{
				prcv->callback = receive_callback;
				qsc_memutils_clear((uint8_t*)prcv->pcns, sizeof(qsmd_connection_state));

				addt = qsc_ipinfo_ipv6_address_any();
				qsc_socket_server_initialize(&prcv->pcns->target);
				qsc_socket_server_initialize(&srvs);

				serr = qsc_socket_server_listen_ipv6(&srvs, &prcv->pcns->target, &addt, QSMD_CLIENT_PORT);

				if (serr == qsc_socket_exception_success)
				{
					qerr = listener_duplex_start(kset, prcv, send_func, key_query);
				}
				else
				{
					qsmd_log_message(qsmd_messages_connection_fail);
					qerr = qsmd_error_connection_failure;
				}

				qsmd_connection_close(prcv->pcns, qsmd_error_none, false);
				(void)qsc_socket_close_socket(&srvs);
				qsmd_connection_state_dispose(prcv->pcns);
				qsc_memutils_secure_erase((uint8_t*)prcv->pcns, sizeof(qsmd_connection_state));
				qsc_memutils_alloc_free(prcv->pcns);
				prcv->pcns = NULL;
			}
			else
			{
				qsmd_log_message(qsmd_messages_allocate_fail);
				qerr = qsmd_error_memory_allocation;
			}

			qsc_memutils_clear((uint8_t*)prcv, sizeof(listener_receiver_state));
			qsc_memutils_alloc_free(prcv);
			prcv = NULL;
		}
		else
		{
			qsmd_log_message(qsmd_messages_allocate_fail);
			qerr = qsmd_error_memory_allocation;
		}
	}
	else
	{
		qsmd_log_message(qsmd_messages_invalid_request);
		qerr = qsmd_error_invalid_input;
	}


	return qerr;
}

#if defined(QSMD_RATCHET_SYNC_EXPERIMENTAL) || defined(QSMD_RATCHET_SYNC_INTEGRATION)
#include "ratchet_sync.h"
#if !defined(QSMD_ASYMMETRIC_RATCHET)
#error The experimental Duplex barrier requires the existing ratchet implementation.
#endif

/*! \brief Candidate authenticated barrier operation codes. */
typedef enum qsmd_sync_operation
{
	qsmd_sync_intent = 1U, /*!< Responder asks coordinator to rekey. */
	qsmd_sync_prepare = 2U, /*!< Coordinator closes old application send admission. */
	qsmd_sync_drained = 3U, /*!< Responder has closed old application send admission. */
	qsmd_sync_confirm = 4U, /*!< Coordinator proves possession of new keys. */
	qsmd_sync_confirmed = 5U /*!< Responder proves possession of new keys. */
} qsmd_sync_operation;

/*! \brief Check whether the selected ratchet construction fits the current wire profile.
* \param kind: Candidate ratchet kind.
* \return True when supported by the selected synchronized profile.
*/
static bool qsmd_sync_kind_supported(qsmd_sync_kind kind)
{
	return kind == qsmd_sync_kind_symmetric ||
		(kind == qsmd_sync_kind_asymmetric &&
#if !defined(QSMD_SYNC_FRAGMENTED)
		QSMD_ASYMMETRIC_RATCHET_REQUEST_MESSAGE_SIZE <= QSMD_MESSAGE_MAX &&
#endif
		QSMD_ASYMMETRIC_RATCHET_RESPONSE_MESSAGE_SIZE <= QSMD_MESSAGE_MAX);
}

/*! \brief Test whether an owner can admit a new application send.
* \param state: Initialized exclusive state.
* \return True before the local traffic barrier.
*/
static bool qsmd_sync_send_open(const qsmd_sync_state* state)
{
	return state->phase == qsmd_sync_idle || state->phase == qsmd_sync_wait_prepare;
}

/*! \brief Reset the active transition after authenticated confirmation.
* \param state: Initialized exclusive state, with a valid pending epoch.
*/
static void qsmd_sync_complete(qsmd_sync_state* state)
{
	state->epoch += 1U;
	state->started = 0U;
	state->kind = qsmd_sync_kind_none;
	state->phase = qsmd_sync_idle;
	state->intent_seen = false;

	if (state->disposition == qsmd_sync_pending)
	{
		state->disposition = qsmd_sync_completed;
	}
}

/*! \brief Initialize fresh barrier state for an distinct revision connection.
* \param state: Writable, previously unused state.
* \param connection: Borrowed established session, exclusively owned for its remaining lifetime.
* \return True on success; false on invalid connection. No socket ownership transfer.
* \warning Requires a successful native handshake using the distinct revision profile; does not perform a handshake itself. Not a stable public ABI.
*/
bool qsmd_sync_initialize(qsmd_sync_state* state, qsmd_connection_state* connection)
{
	const char expected[QSMD_CONFIG_SIZE] = QSMD_SYNC_PROFILE;
	bool res;

	res = qsc_intutils_verify((const uint8_t*)QSMD_CONFIG_STRING, (const uint8_t*)expected, sizeof(expected)) == 0 && state != NULL && connection != NULL && connection->exflag == qsmd_flag_session_established && connection->txlock != NULL && asymmetric_ratchet_pending(connection) == false;

	if (res == true)
	{
		qsc_memutils_clear(state, sizeof(*state));
		state->connection = connection;
	}

	return res;
}

/*! \brief Abort session, erase cipher and pending key state and shut down the socket.
* \param state: Initialized exclusive state; repeat safe. Owner closes socket and disposes native object later.
*/
void qsmd_sync_abort(qsmd_sync_state* state)
{
	if (state != NULL && state->connection != NULL && state->phase != qsmd_sync_terminal)
	{
		qsmd_connection_state* cns = state->connection;

		state->phase = qsmd_sync_terminal;
		state->kind = qsmd_sync_kind_none;
		state->started = 0U;
		state->intent_seen = false;
#if defined(QSMD_SYNC_FRAGMENTED)
		if (state->fragment != NULL)
		{
			qsc_memutils_secure_erase(state->fragment, QSMD_SYNC_FRAGMENT_TOTAL);
			qsc_memutils_alloc_free(state->fragment);
			state->fragment = NULL;
		}
		state->fragment_used = 0U;
#endif

		if (state->disposition == qsmd_sync_pending)
		{
			state->disposition = qsmd_sync_request_failed;
		}

		cns->exflag = qsmd_flag_none;
		(void)qsc_socket_shut_down(&cns->target, qsc_socket_shut_down_flag_both);
		qsc_rcs_dispose(&cns->rxcpr);
		qsc_rcs_dispose(&cns->txcpr);
		qsc_memutils_secure_erase(cns->rtcs, sizeof(cns->rtcs));
		qsc_memutils_secure_erase(cns->deckey, sizeof(cns->deckey));
		qsc_memutils_secure_erase(cns->enckey, sizeof(cns->enckey));
		qsc_memutils_secure_erase(cns->sigkey, sizeof(cns->sigkey));
		qsc_memutils_secure_erase(cns->verkey, sizeof(cns->verkey));
	}
}

/*! \brief Check active transaction deadline; abort on expiry or invalidated session.
* \param state: Initialized exclusive state.
* \return True if usable; false if terminal or invalid. Owner must poll even without traffic.
*/
bool qsmd_sync_poll(qsmd_sync_state* state)
{
	bool res;

	res = state != NULL && state->connection != NULL && state->phase != qsmd_sync_terminal;

	if (res == true && (state->connection->exflag != qsmd_flag_session_established ||
		(state->phase != qsmd_sync_idle && (state->started == 0U || qsc_timerex_stopwatch_elapsed(state->started) >= QSMD_SYNC_TIMEOUT))))
	{
		qsmd_sync_abort(state);
		res = false;
	}

	return res;
}

/*! \brief Seal and completely send a fixed-size authenticated barrier control.
* \param state: Exclusive session with selected kind and active epoch.
* \param operation: Candidate barrier operation.
* \return True only after full socket send; false requires terminal abort.
*/
static bool qsmd_sync_write_control(qsmd_sync_state* state, qsmd_sync_operation operation)
{
	qsmd_network_packet pkt = { 0U };
	uint8_t plain[QSMD_SYNC_CONTROL_SIZE] = { 0U };
	uint8_t frame[QSMD_HEADER_SIZE + QSMD_SYNC_CONTROL_SIZE + QSMD_MACTAG_SIZE] = { 0U };
	qsmd_connection_state* cns = state->connection;
	bool res;

	res = state->epoch != UINT64_MAX && cns->txseq != UINT64_MAX && qsmd_sync_poll(state);

	if (res == true)
	{
		plain[0U] = QSMD_SYNC_REVISION;
		plain[1U] = (uint8_t)operation;
		plain[2U] = (uint8_t)state->kind;
		qsc_intutils_be64to8(plain + 4U, state->epoch + 1U);
		pkt.pmessage = frame + QSMD_HEADER_SIZE;
		qsmd_header_create(&pkt, (qsmd_flags)QSMD_SYNC_FLAG, cns->txseq + 1U, QSMD_SYNC_CONTROL_SIZE + QSMD_MACTAG_SIZE);
		qsmd_packet_header_serialize(&pkt, frame);
		qsc_rcs_set_associated(&cns->txcpr, frame, QSMD_HEADER_SIZE);
		res = qsc_rcs_transform(&cns->txcpr, pkt.pmessage, plain, sizeof(plain));

		if (res == true)
		{
			cns->txseq += 1U;
			res = qsmd_sync_send_all(&cns->target, frame, sizeof(frame), qsc_socket_send_flag_none, state->started) == sizeof(frame);
		}
	}

	qsc_memutils_secure_erase(plain, sizeof(plain));
	qsc_memutils_secure_erase(frame, sizeof(frame));
	return res && qsmd_sync_poll(state);
}

#if defined(QSMD_SYNC_FRAGMENTED)
/*! \brief Send the signed public-key request as bounded, independently authenticated fragments.
* \param state: Exclusive coordinator after the traffic drain; owns the transaction deadline.
* \return True on complete send, false requires terminal abort. Pending KEM keys are owned by the connection.
*/
static bool qsmd_sync_fragment_send(qsmd_sync_state* state)
{
	qsmd_connection_state* cns = state->connection;
	qsmd_network_packet pkt = { 0U };
	uint8_t hash[QSMD_HASH_SIZE] = { 0U };
	uint8_t* object;
	uint8_t* plain;
	uint8_t* frame;
	size_t slen;
	size_t offset;
	size_t count;
	bool res;

	if (state->epoch == UINT64_MAX || state->phase != qsmd_sync_wait_drained || cns->receiver == true)
	{
		return false;
	}

	object = (uint8_t*)qsc_memutils_malloc(QSMD_SYNC_FRAGMENT_TOTAL);
	plain = (uint8_t*)qsc_memutils_malloc(QSMD_MESSAGE_MAX);
	frame = (uint8_t*)qsc_memutils_malloc(QSMD_HEADER_SIZE + QSMD_MESSAGE_MAX);
	res = false;

	if (object != NULL && plain != NULL && frame != NULL && asymmetric_ratchet_pending(cns) == false &&
		qsmd_cipher_generate_keypair(cns->enckey, cns->deckey, qsc_acp_generate) && asymmetric_ratchet_pending(cns))
	{
		qsc_sha3_compute512(hash, cns->enckey, sizeof(cns->enckey));
		slen = 0U;

		if (qsmd_signature_sign(object, &slen, hash, sizeof(hash), cns->sigkey, qsc_acp_generate) && slen == QSMD_ASYMMETRIC_SIGNATURE_SIZE + QSMD_HASH_SIZE)
		{
			qsc_memutils_copy(object + slen, cns->enckey, sizeof(cns->enckey));
			offset = 0U;
			res = true;

			while (offset < QSMD_SYNC_FRAGMENT_TOTAL && res == true)
			{
				if (cns->txseq == UINT64_MAX || qsmd_sync_poll(state) == false)
				{
					res = false;
					break;
				}

				count = QSMD_SYNC_FRAGMENT_TOTAL - offset;
				if (count > QSMD_SYNC_FRAGMENT_DATA)
				{
					count = QSMD_SYNC_FRAGMENT_DATA;
				}

				qsc_memutils_clear(plain, QSMD_SYNC_FRAGMENT_HEADER);
				plain[0U] = QSMD_SYNC_FRAGMENT_REVISION;
				qsc_intutils_be64to8(plain + 4U, state->epoch + 1U);
				qsc_intutils_be32to8(plain + 12U, (uint32_t)offset);
				qsc_intutils_be32to8(plain + 16U, (uint32_t)QSMD_SYNC_FRAGMENT_TOTAL);
				qsc_memutils_copy(plain + QSMD_SYNC_FRAGMENT_HEADER, object + offset, count);
				pkt.pmessage = frame + QSMD_HEADER_SIZE;
				qsmd_header_create(&pkt, (qsmd_flags)QSMD_SYNC_FRAGMENT_FLAG, cns->txseq + 1U, (uint32_t)(QSMD_SYNC_FRAGMENT_HEADER + count + QSMD_MACTAG_SIZE));
				qsmd_packet_header_serialize(&pkt, frame);
				qsc_rcs_set_associated(&cns->txcpr, frame, QSMD_HEADER_SIZE);
				res = qsc_rcs_transform(&cns->txcpr, pkt.pmessage, plain, QSMD_SYNC_FRAGMENT_HEADER + count);

				if (res == true)
				{
					cns->txseq += 1U;
					res = qsmd_sync_send_all(&cns->target, frame, QSMD_HEADER_SIZE + pkt.msglen, qsc_socket_send_flag_none, state->started) == QSMD_HEADER_SIZE + pkt.msglen;
					offset += count;
				}
			}
		}
	}

	qsc_memutils_secure_erase(hash, sizeof(hash));
	if (object != NULL)
	{
		qsc_memutils_secure_erase(object, QSMD_SYNC_FRAGMENT_TOTAL);
		qsc_memutils_alloc_free(object);
	}
	if (plain != NULL)
	{
		qsc_memutils_secure_erase(plain, QSMD_MESSAGE_MAX);
		qsc_memutils_alloc_free(plain);
	}
	if (frame != NULL)
	{
		qsc_memutils_secure_erase(frame, QSMD_HEADER_SIZE + QSMD_MESSAGE_MAX);
		qsc_memutils_alloc_free(frame);
	}

	return res;
}

/*! \brief Authenticate the next canonical fragment and reassemble the exact profile-sized request.
* \param state: Exclusive responder in the drained asymmetric exchange phase.
* \param packet: Borrowed complete frame with length, timestamp and sequence already checked.
* \return True on accepted fragment or completed response; false requires terminal abort.
*/
static bool qsmd_sync_fragment_receive(qsmd_sync_state* state, const qsmd_network_packet* packet)
{
	qsmd_connection_state* cns = state->connection;
	uint8_t hdr[QSMD_HEADER_SIZE] = { 0U };
	uint8_t* plain;
	size_t count;
	size_t length;
	bool res;

	res = false;
	if (state->fragment_used >= QSMD_SYNC_FRAGMENT_TOTAL || cns->receiver == false)
	{
		return false;
	}
	count = QSMD_SYNC_FRAGMENT_TOTAL - state->fragment_used;
	if (count > QSMD_SYNC_FRAGMENT_DATA)
	{
		count = QSMD_SYNC_FRAGMENT_DATA;
	}
	length = QSMD_SYNC_FRAGMENT_HEADER + count;

	if (count != 0U && packet->msglen == length + QSMD_MACTAG_SIZE && state->epoch != UINT64_MAX && asymmetric_ratchet_pending(cns) == false)
	{
		plain = (uint8_t*)qsc_memutils_malloc(length);

		if (plain != NULL)
		{
			qsmd_packet_header_serialize(packet, hdr);
			qsc_rcs_set_associated(&cns->rxcpr, hdr, sizeof(hdr));

			if (qsc_rcs_transform(&cns->rxcpr, plain, packet->pmessage, length) && plain[0U] == QSMD_SYNC_FRAGMENT_REVISION &&
				plain[1U] == 0U && plain[2U] == 0U && plain[3U] == 0U && qsc_intutils_be8to64(plain + 4U) == state->epoch + 1U &&
				qsc_intutils_be8to32(plain + 12U) == state->fragment_used && qsc_intutils_be8to32(plain + 16U) == QSMD_SYNC_FRAGMENT_TOTAL)
			{
				if (state->fragment == NULL)
				{
					state->fragment = (uint8_t*)qsc_memutils_malloc(QSMD_SYNC_FRAGMENT_TOTAL);
				}

				if (state->fragment != NULL)
				{
					qsc_memutils_copy(state->fragment + state->fragment_used, plain + QSMD_SYNC_FRAGMENT_HEADER, count);
					state->fragment_used += count;
					cns->rxseq += 1U;
					res = true;

					if (state->fragment_used == QSMD_SYNC_FRAGMENT_TOTAL)
					{
						res = asymmetric_ratchet_response_plain(cns, state->fragment, state->started);
						qsc_memutils_secure_erase(state->fragment, QSMD_SYNC_FRAGMENT_TOTAL);
						qsc_memutils_alloc_free(state->fragment);
						state->fragment = NULL;
						state->fragment_used = 0U;

						if (res == true)
						{
							state->phase = qsmd_sync_wait_confirm;
						}
					}
				}
			}

			qsc_memutils_secure_erase(plain, length);
			qsc_memutils_alloc_free(plain);
		}
	}

	return res;
}
#endif

/*! \brief Start selected existing exchange after the authenticated drain boundary.
* \param state: Exclusive coordinator with both send directions drained.
* \return True on full request transmission and appropriate phase transition.
*/
static bool qsmd_sync_exchange(qsmd_sync_state* state)
{
	bool res;

	res = state->connection->txseq != UINT64_MAX;

	if (res == true)
	{
		if (state->kind == qsmd_sync_kind_asymmetric)
		{
#if defined(QSMD_SYNC_FRAGMENTED)
			res = qsmd_sync_fragment_send(state);
#else
			res = qsmd_send_asymmetric_ratchet_request_internal(state->connection, state->started);
#endif
			if (res == true)
			{
				state->phase = qsmd_sync_wait_response;
			}
		}
		else
		{
			res = qsmd_send_symmetric_ratchet_request_internal(state->connection, state->started);
			state->phase = qsmd_sync_wait_confirmed;

			if (res == true)
			{
				res = qsmd_sync_write_control(state, qsmd_sync_confirm);
			}
		}
	}

	return res && qsmd_sync_poll(state);
}

/*! \brief Admit a local ratchet request, without reporting completion.
* \param state: Initialized exclusive state.
* \param kind: Requested supported construction.
* \return Control on admission, busy/invalid before mutation, failed on terminal error.
*/
qsmd_sync_result qsmd_sync_request(qsmd_sync_state* state, qsmd_sync_kind kind)
{
	if (state == NULL || state->connection == NULL || qsmd_sync_kind_supported(kind) == false)
	{
		return qsmd_sync_invalid;
	}

	if (qsmd_sync_poll(state) == false)
	{
		return qsmd_sync_failed;
	}

	if (state->phase != qsmd_sync_idle)
	{
		return qsmd_sync_busy;
	}

	if (state->epoch == UINT64_MAX)
	{
		qsmd_sync_abort(state);
		return qsmd_sync_failed;
	}

	state->kind = kind;
	state->started = qsc_timerex_stopwatch_start();
	state->disposition = qsmd_sync_pending;
	state->phase = state->connection->receiver ? qsmd_sync_wait_prepare : qsmd_sync_wait_drained;

	if (qsmd_sync_write_control(state, state->connection->receiver ? qsmd_sync_intent : qsmd_sync_prepare) == false)
	{
		qsmd_sync_abort(state);
		return qsmd_sync_failed;
	}

	return qsmd_sync_control;
}

/*! \brief Send application data only when permitted by the traffic barrier.
* \param state: Initialized exclusive state.
* \param message: Readable non-overlapping plaintext of length bytes.
* \param length: Nonzero plaintext length within the profile limit.
* \param frame: Writable scratch buffer, separate from message, at least header+length+tag bytes.
* \param capacity: Actual frame extent in bytes.
* \return Message on full send; busy/invalid before mutation; failed on terminal error.
* \warning Uses existing blocking transport; owner must not call legacy send or receive functions concurrently.
*/
qsmd_sync_result qsmd_sync_send(qsmd_sync_state* state, const uint8_t* message, size_t length, uint8_t* frame, size_t capacity)
{
	qsmd_network_packet pkt = { 0U };
	size_t extent;

	if (state == NULL || state->connection == NULL || message == NULL || frame == NULL || length == 0U ||
		length > QSMD_MESSAGE_MAX - QSMD_MACTAG_SIZE || capacity < QSMD_HEADER_SIZE + QSMD_MACTAG_SIZE + length)
	{
		return qsmd_sync_invalid;
	}

	if (qsmd_sync_poll(state) == false)
	{
		return qsmd_sync_failed;
	}

	if (qsmd_sync_send_open(state) == false)
	{
		return qsmd_sync_busy;
	}

	pkt.pmessage = frame + QSMD_HEADER_SIZE;
	extent = QSMD_HEADER_SIZE + QSMD_MACTAG_SIZE + length;

	if (qsmd_packet_encrypt(state->connection, &pkt, message, length) == qsmd_error_none)
	{
		qsmd_packet_header_serialize(&pkt, frame);

		if (qsmd_sync_send_all(&state->connection->target, frame, extent, qsc_socket_send_flag_none, state->started) == extent && qsmd_sync_poll(state))
		{
			qsc_memutils_secure_erase(frame, extent);
			return qsmd_sync_message;
		}
	}

	qsc_memutils_secure_erase(frame, extent);
	qsmd_sync_abort(state);
	return qsmd_sync_failed;
}

/*! \brief Apply an authenticated control after exact encoding and epoch checks.
* \param state: Exclusive session.
* \param operation: Authenticated operation byte.
* \param kind: Authenticated selected or requested kind.
* \return True on expected role/phase transition; false requires terminal abort.
*/
static bool qsmd_sync_transition(qsmd_sync_state* state, uint8_t operation, qsmd_sync_kind kind)
{
	bool res;

	res = false;

	if (state->connection->receiver == false)
	{
		if (operation == qsmd_sync_intent && state->phase == qsmd_sync_idle)
		{
			state->started = qsc_timerex_stopwatch_start();
			state->kind = kind;
			state->intent_seen = true;
			state->phase = qsmd_sync_wait_drained;
			res = qsmd_sync_write_control(state, qsmd_sync_prepare);
		}
		else if (operation == qsmd_sync_intent && state->phase == qsmd_sync_wait_drained && state->intent_seen == false)
		{
			/* PREPARE already chose the kind; the responder resolves its local disposition on receipt. */
			state->intent_seen = true;
			res = true;
		}
		else if (operation == qsmd_sync_drained && state->phase == qsmd_sync_wait_drained && state->kind == kind)
		{
			res = qsmd_sync_exchange(state);
		}
		else if (operation == qsmd_sync_confirmed && state->phase == qsmd_sync_wait_confirmed && state->kind == kind)
		{
			qsmd_sync_complete(state);
			res = true;
		}
	}
	else
	{
		if (operation == qsmd_sync_prepare && (state->phase == qsmd_sync_idle || state->phase == qsmd_sync_wait_prepare))
		{
			if (state->phase == qsmd_sync_idle)
			{
				state->started = qsc_timerex_stopwatch_start();
			}
			else if (state->kind != kind)
			{
				state->disposition = qsmd_sync_superseded;
			}

			state->kind = kind;
			state->phase = qsmd_sync_wait_exchange;
			res = qsmd_sync_write_control(state, qsmd_sync_drained);
		}
		else if (operation == qsmd_sync_confirm && state->phase == qsmd_sync_wait_confirm && state->kind == kind)
		{
			res = qsmd_sync_write_control(state, qsmd_sync_confirmed);

			if (res == true)
			{
				qsmd_sync_complete(state);
			}
		}
	}

	return res;
}

/*! \brief Authenticate, decode and process a candidate barrier control record.
* \param state: Exclusive session.
* \param packet: Complete validated outer frame with exact accessible extent.
* \return True on authenticated valid transition; false requires terminal abort.
*/
static bool qsmd_sync_read_control(qsmd_sync_state* state, const qsmd_network_packet* packet)
{
	uint8_t header[QSMD_HEADER_SIZE] = { 0U };
	uint8_t plain[QSMD_SYNC_CONTROL_SIZE] = { 0U };
	qsmd_connection_state* cns = state->connection;
	bool res;

	res = false;

	if (packet->msglen == QSMD_SYNC_CONTROL_SIZE + QSMD_MACTAG_SIZE && state->epoch != UINT64_MAX)
	{
		qsmd_packet_header_serialize(packet, header);
		qsc_rcs_set_associated(&cns->rxcpr, header, sizeof(header));

		if (qsc_rcs_transform(&cns->rxcpr, plain, packet->pmessage, sizeof(plain)) == true)
		{
			cns->rxseq += 1U;

			if (plain[0U] == QSMD_SYNC_REVISION && plain[3U] == 0U && qsc_intutils_be8to64(plain + 4U) == state->epoch + 1U &&
				qsmd_sync_kind_supported((qsmd_sync_kind)plain[2U]) && qsmd_sync_poll(state))
			{
				res = qsmd_sync_transition(state, plain[1U], (qsmd_sync_kind)plain[2U]);
			}
		}
	}

	qsc_memutils_secure_erase(plain, sizeof(plain));
	return res;
}

/*! \brief Process one complete received frame in TCP order.
* \param state: Initialized exclusive state.
* \param packet: Borrowed decoded header and accessible payload; no concurrent access.
* \param payload_length: Exact accessible payload extent.
* \param output: Writable non-overlapping plaintext buffer; required for application frames only.
* \param capacity: Actual output extent in bytes.
* \param written: Writable plaintext length, zero on non-message results.
* \return Message for authenticated application data; control for processed control; invalid on insufficient local output before mutation (same frame may be retried); failed on protocol/crypto error.
*/
qsmd_sync_result qsmd_sync_process(qsmd_sync_state* state, const qsmd_network_packet* packet, size_t payload_length, uint8_t* output, size_t capacity, size_t* written)
{
	qsmd_connection_state* cns;
	bool res;

	if (written == NULL)
	{
		return qsmd_sync_invalid;
	}

	*written = 0U;

	if (state == NULL || state->connection == NULL || packet == NULL)
	{
		return qsmd_sync_invalid;
	}

	if (qsmd_sync_poll(state) == false)
	{
		return qsmd_sync_failed;
	}

	cns = state->connection;
	res = false;
#if defined(QSMD_SYNC_FRAGMENTED)
	if (state->fragment != NULL && (uint8_t)packet->flag != QSMD_SYNC_FRAGMENT_FLAG)
	{
		qsmd_sync_abort(state);
		return qsmd_sync_failed;
	}
#endif

	if (packet->pmessage != NULL && packet->msglen == payload_length && payload_length <= QSMD_MESSAGE_MAX &&
		cns->rxseq != UINT64_MAX && packet->sequence == cns->rxseq + 1U && qsmd_packet_time_valid(packet))
	{
		if (packet->flag == qsmd_flag_encrypted_message && (qsmd_sync_send_open(state) || state->phase == qsmd_sync_wait_drained) && payload_length > QSMD_MACTAG_SIZE)
		{
			if (output == NULL || capacity < payload_length - QSMD_MACTAG_SIZE)
			{
				return qsmd_sync_invalid;
			}

			if (qsmd_packet_decrypt(cns, output, written, packet) == qsmd_error_none && qsmd_sync_poll(state))
			{
				return qsmd_sync_message;
			}

			qsc_memutils_secure_erase(output, payload_length - QSMD_MACTAG_SIZE);
			*written = 0U;
		}
		else if ((uint8_t)packet->flag == QSMD_SYNC_FLAG)
		{
			res = qsmd_sync_read_control(state, packet);
		}
		else if (state->phase == qsmd_sync_wait_exchange && state->kind == qsmd_sync_kind_symmetric && packet->flag == qsmd_flag_symmetric_ratchet_request)
		{
			res = ratchet_dispatch_internal(cns, packet, state->started);

			if (res == true)
			{
				state->phase = qsmd_sync_wait_confirm;
			}
		}
#if defined(QSMD_SYNC_FRAGMENTED)
		else if ((uint8_t)packet->flag == QSMD_SYNC_FRAGMENT_FLAG && state->phase == qsmd_sync_wait_exchange && state->kind == qsmd_sync_kind_asymmetric)
		{
			res = qsmd_sync_fragment_receive(state, packet);
		}
#else
		else if (state->phase == qsmd_sync_wait_exchange && state->kind == qsmd_sync_kind_asymmetric && packet->flag == qsmd_flag_asymmetric_ratchet_request && cns->txseq != UINT64_MAX)
		{
			res = ratchet_dispatch_internal(cns, packet, state->started);

			if (res == true)
			{
				state->phase = qsmd_sync_wait_confirm;
			}
		}
#endif
		else if (state->phase == qsmd_sync_wait_response && state->kind == qsmd_sync_kind_asymmetric && packet->flag == qsmd_flag_asymmetric_ratchet_response)
		{
			res = ratchet_dispatch_internal(cns, packet, state->started);
			state->phase = qsmd_sync_wait_confirmed;

			if (res == true)
			{
				res = qsmd_sync_write_control(state, qsmd_sync_confirm);
			}
		}
	}

	if (res == true && qsmd_sync_poll(state))
	{
		return qsmd_sync_control;
	}

	qsmd_sync_abort(state);
	return qsmd_sync_failed;
}
#endif

#if defined(QSMD_RATCHET_SYNC_INTEGRATION)
/*! \brief Run the exclusive synchronized owner on an already authenticated connection.
* \param connection: Borrowed established connection, exclusively owned until return. Socket is shut down but not closed.
* \param callback: Owner callback; false requests termination. No raw socket or cipher operations permitted.
* \param context: Borrowed application context, valid until return.
* \param interval: Automatic rekey interval in milliseconds; zero disables scheduling.
* \param kind: Scheduled ratchet construction, or none when interval is zero.
* \return No error on requested stop; otherwise native status. After admission, session cipher state is invalidated on return; invalid arguments leave the connection unchanged.
*/
qsmd_errors qsmd_sync_run(qsmd_connection_state* connection, qsmd_sync_owner_callback callback, void* context, uint64_t interval, qsmd_sync_kind kind)
{
	qsmd_sync_state state = { 0U };
	qsmd_network_packet pkt = { 0U };
	struct timeval wait = { 0, 10000L };
	uint8_t* frame;
	uint8_t* plain;
	uint64_t frame_start;
	uint64_t scheduled;
	uint64_t epoch;
	size_t position;
	size_t extent;
	size_t count;
	size_t written;
	qsmd_sync_result result;
	qsmd_errors error;
	qsc_socket_exceptions status;

	if (callback == NULL || (interval != 0U && qsmd_sync_kind_supported(kind) == false) || qsmd_sync_initialize(&state, connection) == false)
	{
		return qsmd_error_invalid_input;
	}

	frame = (uint8_t*)qsc_memutils_malloc(QSMD_HEADER_SIZE + QSMD_MESSAGE_MAX);
	plain = (uint8_t*)qsc_memutils_malloc(QSMD_MESSAGE_MAX);
	error = qsmd_error_memory_allocation;

	if (frame != NULL && plain != NULL)
	{
		error = qsmd_error_connection_failure;

		if (qsc_socket_set_blocking(&connection->target, false) == qsc_socket_exception_success)
		{
			position = 0U;
			extent = QSMD_HEADER_SIZE;
			frame_start = 0U;
			scheduled = qsc_timerex_stopwatch_start();
			epoch = 0U;
			error = qsmd_error_none;

			while (qsmd_sync_poll(&state) == true)
			{
				if (position != 0U && qsc_timerex_stopwatch_elapsed(frame_start) >= QSMD_FRAME_TIMEOUT)
				{
					error = qsmd_error_receive_failure;
					break;
				}

				if (epoch != state.epoch)
				{
					epoch = state.epoch;
					scheduled = qsc_timerex_stopwatch_start();
				}

				if (interval != 0U && scheduled == 0U)
				{
					error = qsmd_error_keychain_fail;
					break;
				}

				if (interval != 0U && state.phase == qsmd_sync_idle && qsc_timerex_stopwatch_elapsed(scheduled) >= interval)
				{
					if (qsmd_sync_request(&state, kind) != qsmd_sync_control)
					{
						error = qsmd_error_keychain_fail;
						break;
					}
				}

				count = 0U;
				status = qsc_socket_receive_progress(&connection->target, frame + position, extent - position, qsc_socket_receive_flag_none, &count);

				if (count != 0U && position == 0U)
				{
					frame_start = qsc_timerex_stopwatch_start();
				}

				position += count;

				if (status != qsc_socket_exception_success && status != qsc_socket_exception_would_block)
				{
					error = qsmd_error_receive_failure;
					break;
				}

				if (position == QSMD_HEADER_SIZE && extent == QSMD_HEADER_SIZE)
				{
					qsmd_packet_header_deserialize(frame, &pkt);

					if (pkt.msglen == 0U || pkt.msglen > QSMD_MESSAGE_MAX)
					{
						error = qsmd_error_invalid_request;
						break;
					}

					extent = QSMD_HEADER_SIZE + pkt.msglen;
				}

				if (position != 0U && (frame_start == 0U || qsc_timerex_stopwatch_elapsed(frame_start) >= QSMD_FRAME_TIMEOUT))
				{
					error = qsmd_error_receive_failure;
					break;
				}

				if (position == extent)
				{
					pkt.pmessage = frame + QSMD_HEADER_SIZE;
					result = qsmd_sync_process(&state, &pkt, pkt.msglen, plain, QSMD_MESSAGE_MAX, &written);
					position = 0U;
					extent = QSMD_HEADER_SIZE;
					frame_start = 0U;

					if (result != qsmd_sync_message && result != qsmd_sync_control)
					{
						error = qsmd_error_receive_failure;
						break;
					}

					if (result == qsmd_sync_message)
					{
						if (callback(&state, context, plain, written) == false)
						{
							break;
						}

						qsc_memutils_secure_erase(plain, written);
					}
				}

				if (callback(&state, context, NULL, 0U) == false)
				{
					break;
				}

				if (count == 0U)
				{
					(void)qsc_socket_receive_ready(&connection->target, &wait);
				}
			}

			if (state.phase == qsmd_sync_terminal)
			{
				error = qsmd_error_keychain_fail;
			}
		}
	}

	qsmd_sync_abort(&state);

	if (frame != NULL)
	{
		qsc_memutils_secure_erase(frame, QSMD_HEADER_SIZE + QSMD_MESSAGE_MAX);
		qsc_memutils_alloc_free(frame);
	}

	if (plain != NULL)
	{
		qsc_memutils_secure_erase(plain, QSMD_MESSAGE_MAX);
		qsc_memutils_alloc_free(plain);
	}

	return error;
}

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
qsmd_errors qsmd_sync_initiate(qsc_socket* socket, const qsmd_server_signature_key* identity, const qsmd_client_verification_key* peer, qsmd_sync_owner_callback callback, void* context, uint64_t interval, qsmd_sync_kind kind)
{
	qsmd_connection_state* connection;
	qsmd_kex_duplex_client_state* kex;
	qsmd_errors error;
	uint64_t now;

	if (socket == NULL || identity == NULL || peer == NULL || callback == NULL ||
		(interval != 0U && qsmd_sync_kind_supported(kind) == false) || socket->connection_status != qsc_socket_state_connected || socket->connection == QSC_UNINITIALIZED_SOCKET)
	{
		return qsmd_error_invalid_input;
	}

	if (qsc_intutils_verify(identity->config, (const uint8_t*)QSMD_CONFIG_STRING, QSMD_CONFIG_SIZE) != 0 ||
		qsc_intutils_verify(peer->config, (const uint8_t*)QSMD_CONFIG_STRING, QSMD_CONFIG_SIZE) != 0)
	{
		return qsmd_error_unknown_protocol;
	}

	now = qsc_timestamp_datetime_utc();

	if (now == 0U || identity->expiration == 0U || identity->expiration < now ||
		peer->expiration == 0U || peer->expiration < now)
	{
		return qsmd_error_key_expired;
	}

	connection = (qsmd_connection_state*)qsc_memutils_calloc(1U, sizeof(qsmd_connection_state));
	kex = (qsmd_kex_duplex_client_state*)qsc_memutils_calloc(1U, sizeof(qsmd_kex_duplex_client_state));
	error = qsmd_error_memory_allocation;

	if (connection != NULL && kex != NULL)
	{
		connection->target = *socket;
		client_duplex_state_initialize(kex, connection, identity, peer);
		error = qsmd_kex_duplex_client_key_exchange(kex, connection);
		if (error == qsmd_error_none)
		{
			qsc_memutils_copy(connection->sigkey, identity->sigkey, QSMD_ASYMMETRIC_SIGNING_KEY_SIZE);
			qsc_memutils_copy(connection->verkey, peer->verkey, QSMD_ASYMMETRIC_VERIFY_KEY_SIZE);
			connection->txlock = qsc_async_mutex_create();

			if (connection->txlock == NULL)
			{
				error = qsmd_error_memory_allocation;
			}
		}

		qsc_memutils_secure_erase(kex, sizeof(*kex));

		if (error == qsmd_error_none)
		{
			error = qsmd_sync_run(connection, callback, context, interval, kind);
		}

		if (connection->txlock != NULL)
		{
			qsc_async_mutex_destroy(connection->txlock);
			connection->txlock = NULL;
		}

		qsmd_connection_state_dispose(connection);
	}

	(void)qsc_socket_shut_down(socket, qsc_socket_shut_down_flag_both);

	if (connection != NULL)
	{
		qsc_memutils_secure_erase(connection, sizeof(*connection));
		qsc_memutils_alloc_free(connection);
	}

	if (kex != NULL)
	{
		qsc_memutils_secure_erase(kex, sizeof(*kex));
		qsc_memutils_alloc_free(kex);
	}

	return error;
}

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
qsmd_errors qsmd_sync_respond(qsc_socket* socket, const qsmd_server_signature_key* identity, bool (*key_query)(uint8_t*, const uint8_t*), qsmd_sync_owner_callback callback, void* context, uint64_t interval, qsmd_sync_kind kind)
{
	qsmd_connection_state* connection;
	qsmd_kex_duplex_server_state* kex;
	listener_receiver_state receiver = { 0U };
	qsmd_errors error;
	uint64_t now;

	if (socket == NULL || identity == NULL || key_query == NULL || callback == NULL ||
		(interval != 0U && qsmd_sync_kind_supported(kind) == false) || socket->connection_status != qsc_socket_state_connected || socket->connection == QSC_UNINITIALIZED_SOCKET)
	{
		return qsmd_error_invalid_input;
	}

	if (qsc_intutils_verify(identity->config, (const uint8_t*)QSMD_CONFIG_STRING, QSMD_CONFIG_SIZE) != 0)
	{
		return qsmd_error_unknown_protocol;
	}

	now = qsc_timestamp_datetime_utc();

	if (now == 0U || identity->expiration == 0U || identity->expiration < now)
	{
		return qsmd_error_key_expired;
	}

	connection = (qsmd_connection_state*)qsc_memutils_calloc(1U, sizeof(qsmd_connection_state));
	kex = (qsmd_kex_duplex_server_state*)qsc_memutils_calloc(1U, sizeof(qsmd_kex_duplex_server_state));
	error = qsmd_error_memory_allocation;

	if (connection != NULL && kex != NULL)
	{
		connection->target = *socket;
		receiver.pcns = connection;
		listener_duplex_state_initialize(kex, &receiver, identity, key_query);
		error = qsmd_kex_duplex_server_key_exchange(kex, connection);
		if (error == qsmd_error_none)
		{
			qsc_memutils_copy(connection->sigkey, identity->sigkey, QSMD_ASYMMETRIC_SIGNING_KEY_SIZE);
			qsc_memutils_copy(connection->verkey, kex->rverkey, QSMD_ASYMMETRIC_VERIFY_KEY_SIZE);
			connection->txlock = qsc_async_mutex_create();

			if (connection->txlock == NULL)
			{
				error = qsmd_error_memory_allocation;
			}
		}

		qsc_memutils_secure_erase(kex, sizeof(*kex));

		if (error == qsmd_error_none)
		{
			error = qsmd_sync_run(connection, callback, context, interval, kind);
		}

		if (connection->txlock != NULL)
		{
			qsc_async_mutex_destroy(connection->txlock);
			connection->txlock = NULL;
		}

		qsmd_connection_state_dispose(connection);
	}

	(void)qsc_socket_shut_down(socket, qsc_socket_shut_down_flag_both);

	if (connection != NULL)
	{
		qsc_memutils_secure_erase(connection, sizeof(*connection));
		qsc_memutils_alloc_free(connection);
	}

	if (kex != NULL)
	{
		qsc_memutils_secure_erase(kex, sizeof(*kex));
		qsc_memutils_alloc_free(kex);
	}

	return error;
}
#endif
