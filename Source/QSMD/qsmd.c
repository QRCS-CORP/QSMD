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

#include "qsmd.h"
#include "transport.h"
#include "logger.h"
#include "async.h"
#include "acp.h"
#include "encoding.h"
#include "intutils.h"
#include "memutils.h"
#include "stringutils.h"
#include "timestamp.h"

#if defined(QSMD_RATCHET_SYNC_EXPERIMENTAL) || defined(QSMD_RATCHET_SYNC_INTEGRATION)
#	include "ratchet_sync.h"
#	if (defined(QSMD_RATCHET_SYNC_EXPERIMENTAL) && !defined(QSMD_KEX_TEST_ENABLED)) || (!defined(QSMD_PRIVATE_PROFILE) && !defined(QSMD_SYNC_FRAGMENTED) && (!defined(QSMD_CONFIG_DILITHIUM_KYBER) || !defined(QSC_DILITHIUM_S5P87) || !defined(QSC_KYBER_S5K4P1024)))
#		error The synchronized wire revision requires the default ML-DSA-87/ML-KEM-1024 profile.
#	endif
/*! \brief Provisional distinct synchronized profile, bound by the existing KEX transcript and KDF. */
const char QSMD_CONFIG_STRING[QSMD_CONFIG_SIZE] = QSMD_SYNC_PROFILE;
#elif defined(QSMD_CONFIG_DILITHIUM_KYBER)
#	if defined(QSC_DILITHIUM_S1P44) && defined(QSC_KYBER_S1K2P512)
const char QSMD_CONFIG_STRING[QSMD_CONFIG_SIZE] = "dilithium-s1_kyber-s1_sha3_rcs256";
#	elif defined(QSC_DILITHIUM_S3P65) && defined(QSC_KYBER_S3K3P768)
const char QSMD_CONFIG_STRING[QSMD_CONFIG_SIZE] = "dilithium-s3_kyber-s3_sha3_rcs256";
#	elif defined(QSC_DILITHIUM_S5P87) && defined(QSC_KYBER_S5K4P1024)
const char QSMD_CONFIG_STRING[QSMD_CONFIG_SIZE] = "dilithium-s5_kyber-s5_sha3_rcs256";
#	elif defined(QSC_DILITHIUM_S5P87) && defined(QSC_KYBER_S6K5P1280)
const char QSMD_CONFIG_STRING[QSMD_CONFIG_SIZE] = "dilithium-s5_kyber-s6_sha3_rcs256";
#	else
#		error Invalid parameter set!
#	endif
#elif defined(QSMD_CONFIG_DILITHIUM_MCELIECE)
#	if defined(QSC_DILITHIUM_S1P44) && defined(QSC_MCELIECE_S1N3488T64)
const char QSMD_CONFIG_STRING[QSMD_CONFIG_SIZE] = "dilithium-s1_mceliece-s1_sha3_rcs";
#	elif defined(QSC_DILITHIUM_S3P65) && defined(QSC_MCELIECE_S3N4608T96)
const char QSMD_CONFIG_STRING[QSMD_CONFIG_SIZE] = "dilithium-s3_mceliece-s3_sha3_rcs";
#	elif defined(QSC_DILITHIUM_S5P87) && defined(QSC_MCELIECE_S5N6688T128)
const char QSMD_CONFIG_STRING[QSMD_CONFIG_SIZE] = "dilithium-s5_mceliece-s5_sha3_rcs";
#	elif defined(QSC_DILITHIUM_S5P87) && defined(QSC_MCELIECE_S6N6960T119)
const char QSMD_CONFIG_STRING[QSMD_CONFIG_SIZE] = "dilithium-s5_mceliece-s6_sha3_rcs";
#	elif defined(QSC_DILITHIUM_S5P87) && defined(QSC_MCELIECE_S7N8192T128)
const char QSMD_CONFIG_STRING[QSMD_CONFIG_SIZE] = "dilithium-s5_mceliece-s7_sha3_rcs";
#	else
#		error Invalid parameter set!
#	endif
#elif defined(QSMD_CONFIG_SPHINCS_MCELIECE)
#	if defined(QSC_SPHINCSPLUS_S1S128SHAKERS) && defined(QSC_MCELIECE_S1N3488T64)
const char QSMD_CONFIG_STRING[QSMD_CONFIG_SIZE] = "sphincs+-s1s_mceliece-s1_sha3_rcs";
#	elif defined(QSC_SPHINCSPLUS_S3S192SHAKERS) && defined(QSC_MCELIECE_S3N4608T96)
const char QSMD_CONFIG_STRING[QSMD_CONFIG_SIZE] = "sphincs+-s3s_mceliece-s3_sha3_rcs";
#	elif defined(QSC_SPHINCSPLUS_S5S256SHAKERS) && defined(QSC_MCELIECE_S5N6688T128)
const char QSMD_CONFIG_STRING[QSMD_CONFIG_SIZE] = "sphincs+-s5s_mceliece-s5_sha3_rcs";
#	elif defined(QSC_SPHINCSPLUS_S5S256SHAKERS) && defined(QSC_MCELIECE_S6N6960T119)
const char QSMD_CONFIG_STRING[QSMD_CONFIG_SIZE] = "sphincs+-s5s_mceliece-s6_sha3_rcs";
#	elif defined(QSC_SPHINCSPLUS_S5S256SHAKERS) && defined(QSC_MCELIECE_S7N8192T128)
const char QSMD_CONFIG_STRING[QSMD_CONFIG_SIZE] = "sphincs+-s5s_mceliece-s7_sha3_rcs";
#	else
#		error Invalid parameter set!
#	endif
#endif

const char QSMD_ERROR_STRINGS[QSMD_ERROR_STRING_DEPTH][QSMD_ERROR_STRING_WIDTH] =
{
	"No error was detected",
	"The socket accept function returned an error",
	"The symmetric cipher had an authentication failure",
	"The communications channel has failed",
	"The device could not make a connection to the remote host",
	"The transmission failed at the KEX connection phase",
	"The asymmetric cipher failed to decapsulate the shared secret",
	"The decryption authentication has failed",
	"The transmission failed at the KEX establish phase",
	"The transmission failed at the KEX exchange phase",
	"The public - key hash is invalid",
	"The server has run out of socket connections",
	"The expected input was invalid",
	"The packet flag was unexpected",
	"The QSMD public key has expired ",
	"The key identity is unrecognized",
	"The ratchet operation has failed",
	"The listener function failed to initialize",
	"The server has run out of memory",
	"The packet has valid time expired",
	"The packet was received out of sequence",
	"The random generator has failed",
	"The receiver failed at the network layer",
	"The transmitter failed at the network layer",
	"The protocol string was not recognized",
	"The expected data could not be verified",
	"The remote host sent an error or disconnect message",
};

const char QSMD_MESSAGE_STRINGS[QSMD_MESSAGE_STRING_DEPTH][QSMD_MESSAGE_STRING_WIDTH] =
{
	"The operation completed succesfully.",
	"The socket server accept function failed.",
	"The listener socket listener could not connect.",
	"The listener socket could not bind to the address.",
	"The listener socket could not be created.",
	"The server is connected to remote host: ",
	"The socket receive function failed.",
	"The server had a memory allocation failure.",
	"The key exchange has experienced a failure.",
	"The server has disconnected from the remote host: ",
	"The server has disconnected the client due to an error",
	"The server has had a socket level error: ",
	"The server has reached the maximum number of connections",
	"The server listener socket has failed.",
	"The server has run out of socket connections",
	"The message decryption has failed",
	"The connection failed or was interrupted",
	"The function received an invalid request",
	"The host received an asymmetric ratchet request",
	"The host received a symmetric ratchet request",
	"The host received an invalid ratchet request "
};

/*!
* \brief Close the network connection between hosts
*
* \param cns: A pointer to the connection state structure
* \param err: The error message
* \param notify: Notify the remote host connection is closing
*/
void qsmd_connection_close(qsmd_connection_state* cns, qsmd_errors err, bool notify)
{
	QSMD_ASSERT(cns != NULL);

	if (cns != NULL)
	{
		if (notify == true)
		{
			qsmd_transport_notify(cns, err);
		}

		/* The owner closes only after all borrowed operations have returned. */
		(void)qsc_socket_close_socket(&cns->target);
	}
}

/*! \brief Send a terminal notification without closing the borrowed socket.
* \param cns: Borrowed connection; caller owns transmit ordering.
* \param err: Protocol status to send.
* \note Best effort; the owner must shut down and close after the receive worker exits.
*/
void qsmd_transport_notify(qsmd_connection_state* cns, qsmd_errors err)
{
	qsmd_network_packet resp = { 0U };
	uint8_t spct[QSMD_HEADER_SIZE + QSMD_MACTAG_SIZE + 1U] = { 0U };
	uint8_t pmsg[1U] = { 0U };

	if (cns != NULL && qsc_socket_is_connected(&cns->target) == true)
	{
#if defined(QSMD_ASYMMETRIC_RATCHET)
		if (cns->txlock != NULL)
		{
			qsc_async_mutex_lock(cns->txlock);
		}
#endif
		if (cns->exflag == qsmd_flag_session_established && cns->txseq != UINT64_MAX)
		{
			cns->txseq += 1U;
			qsmd_header_create(&resp, qsmd_flag_general_error_condition, cns->txseq, QSMD_MACTAG_SIZE + 1U);
			resp.pmessage = spct + QSMD_HEADER_SIZE;
			qsmd_packet_header_serialize(&resp, spct);
			pmsg[0U] = (uint8_t)err;
			qsc_rcs_set_associated(&cns->txcpr, spct, QSMD_HEADER_SIZE);

			if (qsc_rcs_transform(&cns->txcpr, resp.pmessage, pmsg, sizeof(pmsg)) == true)
			{
				(void)qsc_socket_send_all(&cns->target, spct, sizeof(spct), qsc_socket_send_flag_none);
			}
		}
		else if (cns->exflag != qsmd_flag_session_established && err != qsmd_error_none)
		{
			resp.pmessage = spct + QSMD_HEADER_SIZE;
			qsmd_packet_error_message(&resp, err);
			qsmd_packet_header_serialize(&resp, spct);
			(void)qsc_socket_send_all(&cns->target, spct, QSMD_HEADER_SIZE + 1U, qsc_socket_send_flag_none);
		}
#if defined(QSMD_ASYMMETRIC_RATCHET)
		if (cns->txlock != NULL)
		{
			qsc_async_mutex_unlock(cns->txlock);
		}
#endif
	}
}

/*!
* \brief Reset the connection state
*
* \param cns: A pointer to the connection state structure
*/
void qsmd_connection_state_dispose(qsmd_connection_state* cns)
{
	QSMD_ASSERT(cns != NULL);

	if (cns != NULL)
	{
		qsc_rcs_dispose(&cns->rxcpr);
		qsc_rcs_dispose(&cns->txcpr);
		qsc_memutils_secure_erase((uint8_t*)&cns->target, sizeof(qsc_socket));
		cns->target.connection = QSC_UNINITIALIZED_SOCKET;
#if defined(QSMD_ASYMMETRIC_RATCHET)
		qsc_memutils_secure_erase(cns->rtcs, sizeof(cns->rtcs));
		qsc_memutils_secure_erase(cns->deckey, sizeof(cns->deckey));
		qsc_memutils_clear(cns->enckey, sizeof(cns->enckey));
		qsc_memutils_secure_erase(cns->sigkey, sizeof(cns->sigkey));
		qsc_memutils_clear(cns->verkey, sizeof(cns->verkey));
#endif
		cns->rxseq = 0U;
		cns->txseq = 0U;
		cns->cid = 0U;
		cns->exflag = qsmd_flag_none;
		cns->receiver = false;
	}
}

/*!
 * \brief Decrypt an error message.
 *
 * \param cns A pointer to the QSMD connection state structure.
 * \param message [const] The serialized error packet.
 * \param merr A pointer to an \c qsmd_errors error value.
 *
 * \return Returns true if the message was decrypted successfully, false on failure.
 */
bool qsmd_decrypt_error_message(qsmd_errors* merr, qsmd_connection_state* cns, const uint8_t* message)
{
	QSMD_ASSERT(merr != NULL);
	QSMD_ASSERT(cns != NULL);
	QSMD_ASSERT(message != NULL);

	qsmd_network_packet pkt = { 0U };
	uint8_t dmsg[1U] = { 0U };
	const uint8_t* emsg;
	size_t mlen;
	qsmd_errors err;
	bool res;

	mlen = 0U;
	res = false;
	err = qsmd_error_invalid_input;

	if (merr != NULL && cns != NULL && message != NULL)
	{
#if defined(QSMD_ASYMMETRIC_RATCHET)
		if (cns->txlock != NULL)
		{
			qsc_async_mutex_lock(cns->txlock);
		}
#endif
		if (cns->exflag == qsmd_flag_session_established)
		{
			qsmd_packet_header_deserialize(message, &pkt);
			emsg = message + QSMD_HEADER_SIZE;

			if (pkt.flag == qsmd_flag_general_error_condition && cns->rxseq != UINT64_MAX && pkt.sequence == cns->rxseq + 1U)
			{
				/* anti-replay; verify the packet time */
				if (qsmd_packet_time_valid(&pkt) == true)
				{
					if (pkt.msglen == QSMD_MACTAG_SIZE + 1U)
					{
						qsc_rcs_set_associated(&cns->rxcpr, message, QSMD_HEADER_SIZE);
						mlen = pkt.msglen - QSMD_MACTAG_SIZE;

						if (mlen == 1U)
						{
							/* authenticate then decrypt the data */
							if (qsc_rcs_transform(&cns->rxcpr, dmsg, emsg, mlen) == true)
							{
								cns->rxseq += 1;
								err = (dmsg[0U] < QSMD_ERROR_STRING_DEPTH) ? (qsmd_errors)dmsg[0U] : qsmd_error_invalid_request;
								res = true;
							}
							else
							{
								cns->exflag = qsmd_flag_none;
							}
						}
					}
				}
			}
		}
#if defined(QSMD_ASYMMETRIC_RATCHET)
		if (cns->txlock != NULL)
		{
			qsc_async_mutex_unlock(cns->txlock);
		}
#endif
	}

	if (merr != NULL)
	{
		*merr = err;
	}

	return res;
}

/*!
* \brief Return a pointer to a string description of an error code
*
* \param error: The error type
* 
* \return Returns a pointer to an error string or NULL
*/
const char* qsmd_error_to_string(qsmd_errors error)
{
	const char* dsc;

	dsc = NULL;

	if ((size_t)error < QSMD_ERROR_STRING_DEPTH && error >= 0)
	{
		dsc = QSMD_ERROR_STRINGS[(size_t)error];
	}

	return dsc;
}

/*!
* \brief Populate a packet header and set the creation time
*
* \param packetout: A pointer to the output packet structure
* \param flag: The packet flag
* \param sequence: The packet sequence number
* \param msglen: The length of the message array
*/
void qsmd_header_create(qsmd_network_packet* packetout, qsmd_flags flag, uint64_t sequence, uint32_t msglen)
{
	QSMD_ASSERT(packetout != NULL);

	if (packetout != NULL)
	{
		packetout->flag = flag;
		packetout->sequence = sequence;
		packetout->msglen = msglen;
		/* set the packet creation time */
		qsmd_packet_set_utc_time(packetout);
	}
}

/*!
* \brief Validate a packet header and timestamp
*
* \param cns: A pointer to the connection state structure
* \param packetin: A pointer to the input packet structure
* \param kexflag: The packet flag
* \param pktflag: The packet flag
* \param sequence: The packet sequence number
* \param msglen: The length of the message array
*
* \return: Returns the function error state
*/
qsmd_errors qsmd_header_validate(qsmd_connection_state* cns, const qsmd_network_packet* packetin, qsmd_flags kexflag, qsmd_flags pktflag, uint64_t sequence, uint32_t msglen)
{
	QSMD_ASSERT(cns != NULL);
	QSMD_ASSERT(packetin != NULL);

	qsmd_errors merr;

	merr = qsmd_error_invalid_input;

	if (cns != NULL && packetin != NULL)
	{
		if (packetin->flag == qsmd_flag_general_error_condition)
		{
			if (packetin->pmessage != NULL && packetin->msglen == QSMD_ERROR_MESSAGE_SIZE && packetin->sequence == QSMD_ERROR_SEQUENCE &&
				packetin->pmessage[0U] != 0U && packetin->pmessage[0U] < QSMD_ERROR_STRING_DEPTH)
			{
				merr = (qsmd_errors)packetin->pmessage[0U];
			}
			else
			{
				merr = qsmd_error_invalid_request;
			}
		}
		else
		{
			if (qsmd_packet_time_valid(packetin) == true)
			{
				if (packetin->msglen == msglen)
				{
					if (packetin->sequence == sequence)
					{
						if (packetin->flag == pktflag)
						{
							if (cns->exflag == kexflag)
							{
								if (cns->rxseq != UINT64_MAX)
								{
									cns->rxseq += 1U;
									merr = qsmd_error_none;
								}
								else
								{
									merr = qsmd_error_channel_down;
								}
							}
							else
							{
								merr = qsmd_error_invalid_request;
							}
						}
						else
						{
							merr = qsmd_error_invalid_request;
						}
					}
					else
					{
						merr = qsmd_error_packet_unsequenced;
					}
				}
				else
				{
					merr = qsmd_error_receive_failure;
				}
			}
			else
			{
				merr = qsmd_error_message_time_invalid;
			}
		}
	}

	return merr;
}

/*!
* \brief Generate a QSMD key-pair; generates the public and private asymmetric signature keys.
*
* \param pubkey: The public key, distributed to clients
* \param prikey: The private key, a secret key known only by the server
* \param keyid: [const] The key identity string
* \warning On cryptographic generation failure, both output records are cleared. A zero expiration indicates failure.
*/
void qsmd_generate_keypair(qsmd_client_verification_key* pubkey, qsmd_server_signature_key* prikey, const uint8_t* keyid)
{
	QSMD_ASSERT(prikey != NULL);
	QSMD_ASSERT(pubkey != NULL);
	QSMD_ASSERT(keyid != NULL);

	if (prikey != NULL && pubkey != NULL && keyid != NULL)
	{
		/* add the timestamp plus duration to the key */
		prikey->expiration = qsc_timestamp_datetime_utc() + QSMD_PUBKEY_DURATION_SECONDS;

		/* set the configuration string and key-identity strings */
		qsc_memutils_copy(prikey->config, QSMD_CONFIG_STRING, QSMD_CONFIG_SIZE);
		qsc_memutils_copy(prikey->keyid, keyid, QSMD_KEYID_SIZE);

		/* generate the signature key-pair */
		if (qsmd_signature_generate_keypair(prikey->verkey, prikey->sigkey, qsc_acp_generate) == false)
		{
			qsc_memutils_secure_erase(prikey, sizeof(*prikey));
			qsc_memutils_clear(pubkey, sizeof(*pubkey));
			return;
		}

		/* copy the key expiration, config, key-id, and the signatures verification key, to the public key structure */
		pubkey->expiration = prikey->expiration;
		qsc_memutils_copy(pubkey->config, prikey->config, QSMD_CONFIG_SIZE);
		qsc_memutils_copy(pubkey->keyid, prikey->keyid, QSMD_KEYID_SIZE);
		qsc_memutils_copy(pubkey->verkey, prikey->verkey, QSMD_ASYMMETRIC_VERIFY_KEY_SIZE);
	}
}

/*!
* \brief Get the error string description
*
* \param emsg: The message enumeration
* 
* \return Returns a pointer to the message string or NULL
*/
const char* qsmd_get_error_description(qsmd_messages emsg)
{
	const char* dsc;

	dsc = NULL;

	if ((size_t)emsg < QSMD_MESSAGE_STRING_DEPTH && emsg >= 0U)
	{
		dsc = QSMD_MESSAGE_STRINGS[(size_t)emsg];
	}

	return dsc;
}

/*!
* \brief Log the message, socket error, and string description
*
* \param emsg: The message enumeration
* \param err: The socket exception enumeration
* \param msg: [const] The message string
*/
void qsmd_log_error(qsmd_messages emsg, qsc_socket_exceptions err, const char* msg)
{
	QSMD_ASSERT(msg != NULL);

	char mtmp[QSMD_ERROR_STRING_WIDTH * 2] = { 0 };
	const char* perr;
	const char* phdr;
	const char* pmsg;

	pmsg = qsmd_get_error_description(emsg);

	if (pmsg != NULL)
	{
		if (msg != NULL)
		{
			qsc_stringutils_copy_string(mtmp, sizeof(mtmp), pmsg);
			qsc_stringutils_concat_strings(mtmp, sizeof(mtmp), msg);
			qsmd_logger_write(mtmp);
		}
		else
		{
			qsmd_logger_write(pmsg);
		}
	}

	phdr = qsmd_get_error_description(qsmd_messages_socket_message);
	perr = qsc_socket_error_to_string(err);

	if (pmsg != NULL && perr != NULL)
	{
		qsc_stringutils_clear_string(mtmp);
		qsc_stringutils_copy_string(mtmp, sizeof(mtmp), phdr);
		qsc_stringutils_concat_strings(mtmp, sizeof(mtmp), perr);
		qsmd_logger_write(mtmp);
	}
}

/*!
* \brief Log a message
*
* \param emsg: The message enumeration
*/
void qsmd_log_message(qsmd_messages emsg)
{
	const char* msg = qsmd_get_error_description(emsg);

	if (msg != NULL)
	{
		qsmd_logger_write(msg);
	}
}

/*!
* \brief Log a system error message
*
* \param err: The system error enumerator
*/
void qsmd_log_system_error(qsmd_errors err)
{
	char mtmp[QSMD_ERROR_STRING_WIDTH * 2U] = { 0 };
	const char* perr;
	const char* pmsg;

	pmsg = qsmd_error_to_string(qsmd_messages_system_message);
	perr = qsmd_error_to_string(err);

	qsc_stringutils_copy_string(mtmp, sizeof(mtmp), pmsg);
	qsc_stringutils_concat_strings(mtmp, sizeof(mtmp), ": ");
	qsc_stringutils_concat_strings(mtmp, sizeof(mtmp), perr);

	qsmd_logger_write(mtmp);
}

/*!
* \brief Log a message and description
*
* \param emsg: The message enumeration
* \param msg: [const] The message string
*/
void qsmd_log_write(qsmd_messages emsg, const char* msg)
{
	QSMD_ASSERT(msg != NULL);

	const char* pmsg = qsmd_get_error_description(emsg);

	if (pmsg != NULL)
	{
		if (msg != NULL)
		{
			char mtmp[QSMD_ERROR_STRING_WIDTH + 1U] = { 0 };

			qsc_stringutils_copy_string(mtmp, sizeof(mtmp), pmsg);

			if ((qsc_stringutils_string_size(msg) + qsc_stringutils_string_size(mtmp)) < sizeof(mtmp))
			{
				qsc_stringutils_concat_strings(mtmp, sizeof(mtmp), msg);
				qsmd_logger_write(mtmp);
			}
		}
		else
		{
			qsmd_logger_write(pmsg);
		}
	}
}

/*!
* \brief Clear a packet's state
*
* \param packet: Caller-owned packet; pmessage must cover msglen writable bytes.
* \note Erases payload and resets header without freeing the payload.
*/
void qsmd_packet_clear(qsmd_network_packet* packet)
{
	QSMD_ASSERT(packet != NULL);

	if (packet != NULL)
	{
		if (packet->msglen != 0U)
		{
			qsc_memutils_secure_erase(packet->pmessage, packet->msglen);
		}

		packet->flag = (uint8_t)qsmd_flag_none;
		packet->msglen = 0U;
		packet->sequence = 0U;
		packet->utctime = 0U;
	}
}

/*!
* \brief Decrypt a message and copy it to the message output
*
* \param cns: A pointer to the connection state structure
* \param message: The message output array
* \param msglen: A pointer receiving the message length
* \param packetin: [const] A pointer to the input packet structure
*
* \return: Returns the function error state
* \warning The caller must provide accessible packet payload bytes and sufficient plaintext capacity; this legacy API cannot verify actual extents.
*/
qsmd_errors qsmd_packet_decrypt(qsmd_connection_state* cns, uint8_t* message, size_t* msglen, const qsmd_network_packet* packetin)
{

	uint8_t hdr[QSMD_HEADER_SIZE] = { 0U };
	qsmd_errors qerr;

	qerr = qsmd_error_invalid_input;
	if (msglen != NULL)
	{
		*msglen = 0U;
	}

	if (cns != NULL && message != NULL && msglen != NULL && packetin != NULL && packetin->pmessage != NULL && packetin->msglen <= QSMD_MESSAGE_MAX)
	{
#if defined(QSMD_ASYMMETRIC_RATCHET)
		if (cns->txlock != NULL)
		{
			qsc_async_mutex_lock(cns->txlock);
		}
#endif
		if (packetin->flag == qsmd_flag_encrypted_message && cns->rxseq != UINT64_MAX && packetin->sequence == cns->rxseq + 1U)
		{
			if (cns->exflag == qsmd_flag_session_established)
			{
				if (qsmd_packet_time_valid(packetin) == true)
				{
					if (packetin->msglen > QSMD_MACTAG_SIZE)
					{
						/* serialize the header and add it to the ciphers associated data */
						qsmd_packet_header_serialize(packetin, hdr);

						qsc_rcs_set_associated(&cns->rxcpr, hdr, QSMD_HEADER_SIZE);
						*msglen = (size_t)packetin->msglen - QSMD_MACTAG_SIZE;

						/* authenticate then decrypt the data */
						if (qsc_rcs_transform(&cns->rxcpr, message, packetin->pmessage, *msglen) == true)
						{
							cns->rxseq += 1U;
							qerr = qsmd_error_none;
						}
						else
						{
							*msglen = 0U;
							cns->exflag = qsmd_flag_none;
							qerr = qsmd_error_authentication_failure;
						}
					}
					else
					{
						*msglen = 0U;
						qerr = qsmd_error_receive_failure;
					}
				}
				else
				{
					qerr = qsmd_error_message_time_invalid;
				}
			}
			else
			{
				qerr = qsmd_error_channel_down;
			}
		}
		else
		{
			qerr = qsmd_error_packet_unsequenced;
		}
#if defined(QSMD_ASYMMETRIC_RATCHET)
		if (cns->txlock != NULL)
		{
			qsc_async_mutex_unlock(cns->txlock);
		}
#endif
	}

	return qerr;
}

/*!
* \brief Encrypt a message and build an output packet
*
* \param cns: A pointer to the connection state structure
* \param packetout: A pointer to the output packet structure
* \param message: [const] The input message array
* \param msglen: The length of the message array
*
* \return: Returns the function error state
* \warning The caller must provide payload capacity for msglen plus the authentication tag. A transform failure invalidates the session.
*/
qsmd_errors qsmd_packet_encrypt(qsmd_connection_state* cns, qsmd_network_packet* packetout, const uint8_t* message, size_t msglen)
{

	qsmd_errors qerr;

	qerr = qsmd_error_invalid_input;

	if (cns != NULL && message != NULL && packetout != NULL && packetout->pmessage != NULL && msglen <= QSMD_MESSAGE_MAX - QSMD_MACTAG_SIZE && msglen != 0U)
	{
#if defined(QSMD_ASYMMETRIC_RATCHET)
		if (cns->txlock != NULL)
		{
			qsc_async_mutex_lock(cns->txlock);
		}
#endif
		if (cns->txseq != UINT64_MAX && cns->exflag == qsmd_flag_session_established
#if defined(QSMD_ASYMMETRIC_RATCHET)
			&& (QSMD_ASYMMETRIC_ENCAPSULATION_KEY_SIZE > QSMD_MESSAGE_MAX || qsc_memutils_zeroed(cns->enckey, sizeof(cns->enckey)) == true)
#endif
		)
		{
			uint8_t hdr[QSMD_HEADER_SIZE] = { 0U };

			/* assemble the encryption packet */
			cns->txseq += 1U;
			qsmd_header_create(packetout, qsmd_flag_encrypted_message, cns->txseq, (uint32_t)msglen + QSMD_MACTAG_SIZE);

			/* serialize the header and add it to the ciphers associated data */
			qsmd_packet_header_serialize(packetout, hdr);
			qsc_rcs_set_associated(&cns->txcpr, hdr, QSMD_HEADER_SIZE);
			/* encrypt the message */
			if (qsc_rcs_transform(&cns->txcpr, packetout->pmessage, message, msglen) == true)
			{
				qerr = qsmd_error_none;
			}
			else
			{
				packetout->msglen = 0U;
				cns->exflag = qsmd_flag_none;
				qerr = qsmd_error_transmit_failure;
			}
		}
		else
		{
			qerr = qsmd_error_channel_down;
		}
#if defined(QSMD_ASYMMETRIC_RATCHET)
		if (cns->txlock != NULL)
		{
			qsc_async_mutex_unlock(cns->txlock);
		}
#endif
	}

	return qerr;
}

/*!
* \brief Populate a packet structure with an error message
*
* \param packet: A pointer to the packet structure
* \param error: The error type
*/
void qsmd_packet_error_message(qsmd_network_packet* packet, qsmd_errors error)
{
	QSMD_ASSERT(packet != NULL);

	if (packet != NULL)
	{
		packet->flag = qsmd_flag_general_error_condition;
		packet->msglen = QSMD_ERROR_MESSAGE_SIZE;
		packet->sequence = QSMD_ERROR_SEQUENCE;
		packet->pmessage[0U] = (uint8_t)error;
		qsmd_packet_set_utc_time(packet);
	}
}

/*!
* \brief Deserialize a byte array to a packet header
*
* \param header: [const] Readable QSMD_HEADER_SIZE-byte header.
* \param packet: Caller-owned destination packet; payload pointer is retained.
*/
void qsmd_packet_header_deserialize(const uint8_t* header, qsmd_network_packet* packet)
{
	QSMD_ASSERT(header != NULL);
	QSMD_ASSERT(packet != NULL);

	if (header != NULL && packet != NULL)
	{
		size_t pos;

		packet->flag = header[0U];
		pos = QSMD_FLAG_SIZE;
		packet->msglen = qsc_intutils_le8to32(header + pos);
		pos += QSMD_MSGLEN_SIZE;
		packet->sequence = qsc_intutils_le8to64(header + pos);
		pos += QSMD_SEQUENCE_SIZE;
		packet->utctime = qsc_intutils_le8to64(header + pos);
	}
}

/*!
* \brief Serialize a packet header to a byte array
*
* \param packet: [const] A pointer to the packet structure to serialize
* \param header: Caller-owned writable QSMD_HEADER_SIZE-byte header.
*/
void qsmd_packet_header_serialize(const qsmd_network_packet* packet, uint8_t* header)
{
	QSMD_ASSERT(header != NULL);
	QSMD_ASSERT(packet != NULL);

	if (header != NULL && packet != NULL)
	{
		size_t pos;

		header[0U] = packet->flag;
		pos = QSMD_FLAG_SIZE;
		qsc_intutils_le32to8(header + pos, packet->msglen);
		pos += QSMD_MSGLEN_SIZE;
		qsc_intutils_le64to8(header + pos, packet->sequence);
		pos += QSMD_SEQUENCE_SIZE;
		qsc_intutils_le64to8(header + pos, packet->utctime);
	}
}

/*!
* \brief Sets the local UTC seconds time in the packet header
*
* \param packet: A pointer to a network packet
*/
void qsmd_packet_set_utc_time(qsmd_network_packet* packet)
{
	QSMD_ASSERT(packet != NULL);

	if (packet != NULL)
	{
		packet->utctime = qsc_timestamp_datetime_utc();
	}
}

/*!
* \brief Checks the local UTC seconds time against the packet sent time for validity within the packet time threshold
*
* \param packet: [const] A pointer to a network packet
*
* \return Returns true if the packet was received within the valid-time threshold
*/
bool qsmd_packet_time_valid(const qsmd_network_packet* packet)
{
	QSMD_ASSERT(packet != NULL);

	uint64_t ltime;
	bool res;

	res = false;

	if (packet != NULL)
	{
		ltime = qsc_timestamp_datetime_utc();

		/* two-way variance to account for differences in system clocks */
		if (ltime > 0U && ltime < UINT64_MAX &&
			UINT64_MAX - packet->utctime >= QSMD_PACKET_TIME_THRESHOLD &&
			packet->utctime >= QSMD_PACKET_TIME_THRESHOLD)
		{
			res = (ltime >= packet->utctime - QSMD_PACKET_TIME_THRESHOLD && ltime <= packet->utctime + QSMD_PACKET_TIME_THRESHOLD);
		}
	}

	return res;
}

/*!
* \brief Compares two public keys for equality
*
* \param a: [const] The first public key
* \param b: [const] The second public key
*
* \return Returns true if the certificates are identical
*/
bool qsmd_public_key_compare(const qsmd_client_verification_key* a, const qsmd_client_verification_key* b)
{
	QSMD_ASSERT(a != NULL);
	QSMD_ASSERT(b != NULL);

	bool res;

	res = false;

	if (a != NULL && b != NULL)
	{
		if (a->expiration == b->expiration)
		{
			if (qsc_memutils_are_equal(a->config, b->config, QSMD_CONFIG_SIZE) == true)
			{
				if (qsc_memutils_are_equal(a->keyid, b->keyid, QSMD_KEYID_SIZE) == true)
				{
					res = qsc_memutils_are_equal(a->verkey, b->verkey, QSMD_ASYMMETRIC_VERIFY_KEY_SIZE);
				}
			}
		}
	}

	return res;
}

/*! \brief Decodes a bounded legacy public credential without modifying the output on failure.
* \param pubk: [ qsmd_client_verification_key* ] Caller-owned destination.
* \param enck: [const char*] Encoded credential, including an optional trailing NUL.
* \param enclen: [size_t] Accessible input bytes.
* \return [bool] True only for a complete record of the configured profile.
*/
bool qsmd_public_key_decode(qsmd_client_verification_key* pubk, const char* enck, size_t enclen)
{
	qsmd_client_verification_key tmp = { 0U };
	char dtm[QSC_TIMESTAMP_STRING_SIZE] = { 0U };
	char* pvk;
	size_t elen;
	size_t i;
	size_t spos;
	size_t slen;
	bool res;

	res = false;
	elen = qsmd_public_key_encoding_size();

	if (pubk == NULL || enck == NULL || enclen < elen - 2U || enclen > elen + 1U)
	{
		return false;
	}

	/* Legacy writers may include one terminating NUL in the stored extent. */
	if (enck[enclen - 1U] == '\0')
	{
		--enclen;
	}

	/* The fixed prefix is fully inside the minimum accepted record extent. */
	spos = 0U;
	slen = sizeof(QSMD_PUBKEY_HEADER) - 1U;
	if (qsc_memutils_are_equal((const uint8_t*)enck + spos, (const uint8_t*)QSMD_PUBKEY_HEADER, slen) == false)
	{
		return false;
	}
	spos += slen;
	if (enck[spos] != '\n')
	{
		return false;
	}
	++spos;
	slen = sizeof(QSMD_PUBKEY_VERSION) - 1U;
	if (qsc_memutils_are_equal((const uint8_t*)enck + spos, (const uint8_t*)QSMD_PUBKEY_VERSION, slen) == false)
	{
		return false;
	}
	spos += slen;
	if (enck[spos] != '\n')
	{
		return false;
	}
	++spos;
	slen = sizeof(QSMD_PUBKEY_CONFIG_PREFIX) - 1U;
	if (qsc_memutils_are_equal((const uint8_t*)enck + spos, (const uint8_t*)QSMD_PUBKEY_CONFIG_PREFIX, slen) == false)
	{
		return false;
	}
	spos += slen;
	slen = sizeof(QSMD_CONFIG_STRING) - 1U;
	if (qsc_memutils_are_equal((const uint8_t*)enck + spos, (const uint8_t*)QSMD_CONFIG_STRING, slen) == false || enck[spos + slen] != '\n')
	{
		return false;
	}
	qsc_memutils_copy(tmp.config, QSMD_CONFIG_STRING, QSMD_CONFIG_SIZE);
	spos += slen + 1U;
	slen = sizeof(QSMD_PUBKEY_KEYID_PREFIX) - 1U;
	if (qsc_memutils_are_equal((const uint8_t*)enck + spos, (const uint8_t*)QSMD_PUBKEY_KEYID_PREFIX, slen) == false)
	{
		return false;
	}
	spos += slen;
	if (qsc_intutils_hex_to_bin_checked(enck + spos, QSMD_KEYID_SIZE * 2U, tmp.keyid, sizeof(tmp.keyid)) == false)
	{
		return false;
	}
	spos += QSMD_KEYID_SIZE * 2U;
	if (enck[spos] != '\n')
	{
		return false;
	}
	++spos;
	slen = sizeof(QSMD_PUBKEY_EXPIRATION_PREFIX) - 1U;
	if (qsc_memutils_are_equal((const uint8_t*)enck + spos, (const uint8_t*)QSMD_PUBKEY_EXPIRATION_PREFIX, slen) == false)
	{
		return false;
	}
	spos += slen;
	qsc_memutils_copy(dtm, enck + spos, sizeof(dtm) - 1U);
	spos += sizeof(dtm) - 1U;
	tmp.expiration = qsc_timestamp_datetime_to_seconds(dtm);
	if (tmp.expiration == 0U || enck[spos] != '\n')
	{
		return false;
	}
	++spos;

	elen = qsc_encoding_base64_encoded_size(QSMD_ASYMMETRIC_VERIFY_KEY_SIZE);
	pvk = qsc_memutils_malloc(elen + 1U);
	if (pvk != NULL)
	{
		/* Accept the legacy line wrapping and one optional blank line before the footer. */
		for (i = 0U; i < elen && spos < enclen; ++i)
		{
			pvk[i] = enck[spos];
			++spos;
			if ((i + 1U) % QSMD_PUBKEY_LINE_LENGTH == 0U)
			{
				if (spos >= enclen || enck[spos] != '\n')
				{
					break;
				}
				++spos;
			}
		}
		if (i == elen)
		{
			if (elen % QSMD_PUBKEY_LINE_LENGTH != 0U && spos < enclen && enck[spos] == '\n')
			{
				++spos;
			}
			if (spos < enclen && enck[spos] == '\n')
			{
				++spos;
			}
			slen = sizeof(QSMD_PUBKEY_FOOTER) - 1U;
			if (enclen - spos == slen + 1U && enck[spos + slen] == '\n' &&
				qsc_memutils_are_equal((const uint8_t*)enck + spos, (const uint8_t*)QSMD_PUBKEY_FOOTER, slen) == true &&
				qsc_encoding_base64_decoded_size(pvk, elen) == QSMD_ASYMMETRIC_VERIFY_KEY_SIZE)
			{
				res = qsc_encoding_base64_decode(tmp.verkey, sizeof(tmp.verkey), pvk, elen);
			}
		}
		qsc_memutils_alloc_free(pvk);
	}
	if (res == true)
	{
		*pubk = tmp;
	}
	return res;
}

/*! \brief Encodes the legacy public credential into a caller-owned bounded buffer.
* \param enck: [char*] Destination of at least qsmd_public_key_encoding_size() bytes.
* \param enclen: [size_t] Accessible destination capacity.
* \param pubk: [const qsmd_client_verification_key*] Public credential.
* \return [size_t] Bytes written, excluding optional NUL, or zero on failure.
*/
size_t qsmd_public_key_encode(char* enck, size_t enclen, const qsmd_client_verification_key* pubk)
{

	char dtm[QSMD_TIMESTAMP_STRING_SIZE] = { 0 };
	char hexid[(QSMD_KEYID_SIZE * 2U)] = { 0 };
	char* prvs;
	size_t elen;
	size_t slen;
	size_t spos;

	spos = 0U;

	if (enck != NULL && pubk != NULL && enclen >= qsmd_public_key_encoding_size() && pubk->expiration != 0U)
	{
		qsc_timestamp_seconds_to_datetime(pubk->expiration, dtm);
		if (dtm[0U] == '\0')
		{
			return 0U;
		}
		elen = qsc_encoding_base64_encoded_size(QSMD_ASYMMETRIC_VERIFY_KEY_SIZE);
		prvs = qsc_memutils_malloc(elen + 1U);
		if (prvs == NULL)
		{
			return 0U;
		}
		if (qsc_encoding_base64_encode(prvs, elen + 1U, pubk->verkey, QSMD_ASYMMETRIC_VERIFY_KEY_SIZE) == false)
		{
			qsc_memutils_alloc_free(prvs);
			return 0U;
		}
		qsc_memutils_clear(enck, qsmd_public_key_encoding_size());
		slen = sizeof(QSMD_PUBKEY_HEADER) - 1U;
		qsc_memutils_copy(enck, QSMD_PUBKEY_HEADER, slen);
		spos = slen;
		enck[spos] = '\n';
		++spos;

		slen = sizeof(QSMD_PUBKEY_VERSION) - 1U;
		qsc_memutils_copy(enck + spos, QSMD_PUBKEY_VERSION, slen);
		spos += slen;
		enck[spos] = '\n';
		++spos;

		slen = sizeof(QSMD_PUBKEY_CONFIG_PREFIX) - 1U;
		qsc_memutils_copy(enck + spos, QSMD_PUBKEY_CONFIG_PREFIX, slen);
		spos += slen;
		slen = sizeof(QSMD_CONFIG_STRING) - 1U;
		qsc_memutils_copy(enck + spos, QSMD_CONFIG_STRING, slen);
		spos += slen;
		enck[spos] = '\n';
		++spos;

		slen = sizeof(QSMD_PUBKEY_KEYID_PREFIX) - 1U;
		qsc_memutils_copy(enck + spos, QSMD_PUBKEY_KEYID_PREFIX, slen);
		spos += slen;
		qsc_intutils_bin_to_hex(pubk->keyid, hexid, QSMD_KEYID_SIZE);
		slen = sizeof(hexid);
		qsc_memutils_copy(enck + spos, hexid, slen);
		spos += slen;
		enck[spos] = '\n';
		++spos;

		slen = sizeof(QSMD_PUBKEY_EXPIRATION_PREFIX) - 1U;
		qsc_memutils_copy(enck + spos, QSMD_PUBKEY_EXPIRATION_PREFIX, slen);
		spos += slen;
		slen = QSC_TIMESTAMP_STRING_SIZE - 1U;
		qsc_memutils_copy(enck + spos, dtm, slen);
		spos += slen;
		enck[spos] = '\n';
		++spos;

		spos += qsc_stringutils_add_line_breaks(enck + spos, enclen - spos, QSMD_PUBKEY_LINE_LENGTH, prvs, elen);
		qsc_memutils_alloc_free(prvs);
		enck[spos] = '\n';
		++spos;
		slen = sizeof(QSMD_PUBKEY_FOOTER) - 1U;
		qsc_memutils_copy((enck + spos), QSMD_PUBKEY_FOOTER, slen);
		spos += slen;
		enck[spos] = '\n';
		++spos;
	}

	return spos;
}

/*!
* \brief Get the key encoding string size
*
* \return Returns the size of the encoded string
*/
size_t qsmd_public_key_encoding_size(void)
{
	size_t elen;
	size_t klen;

	elen = sizeof(QSMD_PUBKEY_HEADER) - 1U;
	++elen;
	elen += sizeof(QSMD_PUBKEY_VERSION) - 1U;
	++elen;
	elen += sizeof(QSMD_PUBKEY_CONFIG_PREFIX) - 1U;
	elen += sizeof(QSMD_CONFIG_STRING) - 1U;
	++elen;
	elen += sizeof(QSMD_PUBKEY_KEYID_PREFIX) - 1U;
	elen += (QSMD_KEYID_SIZE * 2);
	++elen;
	elen += sizeof(QSMD_PUBKEY_EXPIRATION_PREFIX) - 1U;
	elen += QSC_TIMESTAMP_STRING_SIZE - 1U;
	++elen;
	klen = qsc_encoding_base64_encoded_size(QSMD_ASYMMETRIC_VERIFY_KEY_SIZE);
	elen += klen + (klen / QSMD_PUBKEY_LINE_LENGTH) + 1U;
	++elen;
	elen += sizeof(QSMD_PUBKEY_FOOTER) - 1U;
	++elen;

	return elen;
}

/*!
* \brief Decode a secret signature key structure and copy to an array
*
* \param kset: A pointer to the output server key structure
* \param serk: [const] Readable QSMD_SIGNATURE_KEY_SERIALIZED_SIZE-byte secret record.
* \warning Raw secret serialization is not encrypted or authenticated.
*/
void qsmd_signature_key_deserialize(qsmd_server_signature_key* kset, const uint8_t* serk)
{
	QSMD_ASSERT(kset != NULL);
	QSMD_ASSERT(serk != NULL);

	size_t pos;

	if (kset != NULL && serk != NULL)
	{
		qsc_memutils_copy(kset->config, serk, QSMD_CONFIG_SIZE);
		pos = QSMD_CONFIG_SIZE;
		kset->expiration = qsc_intutils_le8to64((serk + pos));
		pos += QSMD_TIMESTAMP_SIZE;
		qsc_memutils_copy(kset->keyid, (serk + pos), QSMD_KEYID_SIZE);
		pos += QSMD_KEYID_SIZE;
		qsc_memutils_copy(kset->sigkey, (serk + pos), QSMD_ASYMMETRIC_SIGNING_KEY_SIZE);
		pos += QSMD_ASYMMETRIC_SIGNING_KEY_SIZE;
		qsc_memutils_copy(kset->verkey, (serk + pos), QSMD_ASYMMETRIC_VERIFY_KEY_SIZE);
	}
}

/*!
* \brief Encode a secret key structure and copy to a string
*
* \param serk: Writable QSMD_SIGNATURE_KEY_SERIALIZED_SIZE-byte secret record.
* \warning Caller must protect and erase the serialized secret record.
* \param kset: [const] A pointer to the secret server key structure
*/
void qsmd_signature_key_serialize(uint8_t* serk, const qsmd_server_signature_key* kset)
{
	QSMD_ASSERT(serk != NULL);
	QSMD_ASSERT(kset != NULL);

	size_t pos;

	if (serk != NULL && kset != NULL)
	{
		qsc_memutils_copy(serk, kset->config, QSMD_CONFIG_SIZE);
		pos = QSMD_CONFIG_SIZE;
		qsc_intutils_le64to8((serk + pos), kset->expiration);
		pos += QSMD_TIMESTAMP_SIZE;
		qsc_memutils_copy((serk + pos), kset->keyid, QSMD_KEYID_SIZE);
		pos += QSMD_KEYID_SIZE;
		qsc_memutils_copy((serk + pos), kset->sigkey, QSMD_ASYMMETRIC_SIGNING_KEY_SIZE);
		pos += QSMD_ASYMMETRIC_SIGNING_KEY_SIZE;
		qsc_memutils_copy((serk + pos), kset->verkey, QSMD_ASYMMETRIC_VERIFY_KEY_SIZE);
	}
}

/*!
* \brief Serialize a packet to a byte array
*
* \param packet: [const] Input packet with msglen accessible payload bytes.
* \param pstream: Caller-owned output of at least QSMD_HEADER_SIZE + packet->msglen bytes.
* 
* \return Returns the size of the byte stream
*/
size_t qsmd_packet_to_stream(const qsmd_network_packet* packet, uint8_t* pstream)
{
	QSMD_ASSERT(packet != NULL);
	QSMD_ASSERT(pstream != NULL);

	size_t pos;
	size_t res;

	res = 0U;

	if (packet != NULL && pstream != NULL)
	{
		pstream[0U] = packet->flag;
		pos = QSMD_FLAG_SIZE;
		qsc_intutils_le32to8(pstream + pos, packet->msglen);
		pos += QSMD_MSGLEN_SIZE;
		qsc_intutils_le64to8(pstream + pos, packet->sequence);
		pos += QSMD_SEQUENCE_SIZE;
		qsc_intutils_le64to8(pstream + pos, packet->utctime);
		pos += QSMD_TIMESTAMP_SIZE;
		qsc_memutils_copy(pstream + pos, packet->pmessage, packet->msglen);
		res = (size_t)QSMD_HEADER_SIZE + packet->msglen;
	}

	return res;
}

/*!
* \brief Deserialize a byte array to a packet
*
* \param pstream: [const] The header byte array to deserialize
* \param packet: A pointer to the packet structure
* 
* \return Returns true on a valid stream, false otherwise
* \warning Legacy API: caller must provide a complete accessible header and payload, and sufficient packet payload capacity.
*/
bool qsmd_stream_to_packet(const uint8_t* pstream, qsmd_network_packet* packet)
{
	QSMD_ASSERT(packet != NULL);
	QSMD_ASSERT(pstream != NULL);

	size_t pos;
	bool res;

	res = false;

	if (packet != NULL && pstream != NULL)
	{
		packet->flag = pstream[0U];
		pos = QSMD_FLAG_SIZE;
		packet->msglen = qsc_intutils_le8to32(pstream + pos);
		pos += QSMD_MSGLEN_SIZE;
		packet->sequence = qsc_intutils_le8to64(pstream + pos);
		pos += QSMD_SEQUENCE_SIZE;
		packet->utctime = qsc_intutils_le8to64(pstream + pos);
		pos += QSMD_TIMESTAMP_SIZE;
		res = (packet->flag <= (uint8_t)qsmd_flag_general_error_condition &&
			packet->msglen <= QSMD_MESSAGE_MAX && (packet->msglen == 0U || packet->pmessage != NULL));

		if (res == true && packet->msglen != 0U)
		{
			qsc_memutils_copy(packet->pmessage, pstream + pos, packet->msglen);
		}
	}

	return res;
}

#if defined (QSMD_DEBUG_MODE)
/*!
* \brief Test the certificate encoding and decoding functions
*
* \return Returns true if the encoding tests succeed
*/
bool qsmd_certificate_encoding_test(void)
{
	qsmd_client_verification_key pcpy = { 0 };
	qsmd_client_verification_key pkey = { 0 };
	qsmd_server_signature_key skey = { 0 };
	uint8_t keyid[QSMD_KEYID_SIZE] = { 0U };
	char* enck;
	size_t elen;
	bool res;

	res = false;
	if (qsc_acp_generate(keyid, sizeof(keyid)) == false)
	{
		return false;
	}
	qsmd_generate_keypair(&pkey, &skey, keyid);

	elen = qsmd_public_key_encoding_size();
	enck = qsc_memutils_malloc(elen);

	if (enck != NULL)
	{
		qsc_memutils_clear(enck, elen);

		if (qsmd_public_key_encode(enck, elen, &pkey) != 0U && qsmd_public_key_decode(&pcpy, enck, elen) == true)
		{
			res = qsmd_public_key_compare(&pkey, &pcpy);
		}
		qsc_memutils_alloc_free(enck);
	}

	qsc_memutils_secure_erase(&skey, sizeof(skey));

	return res;
}
#endif
