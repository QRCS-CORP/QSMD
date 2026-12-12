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
#include "kex.h"
#include "ratchet_sync.h"
#include "intutils.h"
#include "memutils.h"
#include "timerex.h"
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <sys/socket.h>
#include <netinet/in.h>

/*! \brief Per-owner qualification state; shared completion flags are atomic. */
typedef struct profile_test_owner
{
	qsc_socket socket; /*!< Exclusive connected test socket. */
	const qsmd_server_signature_key* identity; /*!< Borrowed disposable local identity. */
	const qsmd_client_verification_key* peer; /*!< Borrowed pinned remote credential. */
	atomic_bool* completion; /*!< Shared two-entry atomic completion state. */
	uint64_t sent; /*!< Last transmitted application epoch, UINT64_MAX initially. */
	uint64_t received; /*!< Last verified application epoch, UINT64_MAX initially. */
	uint64_t requested; /*!< Last locally requested epoch, UINT64_MAX initially. */
	uint64_t start; /*!< Test stopwatch, in the native timer representation. */
	qsmd_errors error; /*!< Return status recorded by worker. */
	bool responder; /*!< True for responder. */
	bool failed; /*!< Owner-local qualification failure. */
} profile_test_owner;

/*! \brief Disposable pinned initiator credential; initialized before worker startup, read-only until join. */
/*! \brief Test variant: responder requests an asymmetric ratchet at the second epoch. */
static bool profile_test_responder_asymmetric = false;
static qsmd_client_verification_key test_initiator;
/*! \brief Disposable expected responder identifier; initialized before worker startup. */
static uint8_t test_responder_id[QSMD_KEYID_SIZE];

/*! \brief Return only the pinned initiator key for this test's responder identifier.
* \param output Writable verification-key buffer of QSMD_ASYMMETRIC_VERIFY_KEY_SIZE bytes.
* \param keyid Readable responder identifier of QSMD_KEYID_SIZE bytes.
* \return True on the expected identifier, otherwise false without writing.
*/
static bool profile_test_query(uint8_t* output, const uint8_t* keyid)
{
	bool res;

	res = (output != NULL && keyid != NULL && qsc_intutils_verify(keyid, test_responder_id, sizeof(test_responder_id)) == 0);

	if (res == true)
	{
		qsc_memutils_copy(output, test_initiator.verkey, sizeof(test_initiator.verkey));
	}

	return res;
}

/*! \brief Exercise application exchange before and after alternating asymmetric and symmetric ratchets.
* \param state Borrowed owner-only synchronized state, valid during callback.
* \param context Exclusive test owner record.
* \param message Borrowed authenticated message, or NULL for a tick.
* \param length Exact message length, zero for a tick.
* \return True to continue; false after completion or diagnostic failure.
*/
static bool profile_test_callback(qsmd_sync_state* state, void* context, const uint8_t* message, size_t length)
{
	profile_test_owner* owner;
	uint8_t tx[8U] = { 0U, 0xA5U, 0U, 0xFFU, 0x55U, 0U, 0x10U, 0x80U };
	uint8_t frame[QSMD_HEADER_SIZE + sizeof(tx) + QSMD_MACTAG_SIZE] = { 0U };
	uint8_t expected[8U] = { 0U, 0xA5U, 0U, 0xFFU, 0x55U, 0U, 0x10U, 0x80U };
	size_t role;
	qsmd_sync_kind kind;
	qsmd_sync_result result;

	owner = (profile_test_owner*)context;
	role = owner->responder == true ? 1U : 0U;

	if (state->epoch > 3U || qsc_timerex_stopwatch_elapsed(owner->start) >= 150000U)
	{
		fprintf(stderr, "[FAIL] owner %zu epoch/deadline: %llu\n", role, (unsigned long long)state->epoch);
		owner->failed = true;
		return false;
	}

	if (message != NULL)
	{
		expected[0U] = (uint8_t)state->epoch;
		expected[2U] = (uint8_t)(1U - role);

		if (length != sizeof(expected) || owner->received == state->epoch || qsc_intutils_verify(expected, message, sizeof(expected)) != 0)
		{
			fprintf(stderr, "[FAIL] owner %zu message mismatch at epoch %llu\n", role, (unsigned long long)state->epoch);
			owner->failed = true;
			return false;
		}

		owner->received = state->epoch;
	}

	if (state->phase == qsmd_sync_idle)
	{
		if (owner->sent != state->epoch)
		{
			tx[0U] = (uint8_t)state->epoch;
			tx[2U] = (uint8_t)role;
			result = qsmd_sync_send(state, tx, sizeof(tx), frame, sizeof(frame));

			if (result != qsmd_sync_message)
			{
				fprintf(stderr, "[FAIL] owner %zu send at epoch %llu: %d\n", role, (unsigned long long)state->epoch, (int)result);
				owner->failed = true;
				return false;
			}

			owner->sent = state->epoch;
		}

		if (owner->sent == state->epoch && owner->received == state->epoch)
		{
			if (state->epoch == 3U)
			{
				atomic_store(&owner->completion[role], true);
				return !atomic_load(&owner->completion[1U - role]);
			}

			if ((state->epoch % 2U) == role && owner->requested != state->epoch)
			{
				kind = state->epoch == 1U && profile_test_responder_asymmetric == false ? qsmd_sync_kind_symmetric : qsmd_sync_kind_asymmetric;
				result = qsmd_sync_request(state, kind);

				if (result != qsmd_sync_control)
				{
					fprintf(stderr, "[FAIL] owner %zu ratchet at epoch %llu: %d\n", role, (unsigned long long)state->epoch, (int)result);
					owner->failed = true;
					return false;
				}

				owner->requested = state->epoch;
			}
		}
	}

	return true;
}

/*! \brief Run one exclusive native session owner on a connected test socket.
* \param context Borrowed owner record, exclusively written by this thread until join.
* \return NULL after session termination.
*/
static void* profile_test_worker(void* context)
{
	profile_test_owner* owner;

	owner = (profile_test_owner*)context;
	owner->start = qsc_timerex_stopwatch_start();

	if (owner->responder == true)
	{
		owner->error = qsmd_sync_respond(&owner->socket, owner->identity, profile_test_query, profile_test_callback, owner, 0U, qsmd_sync_kind_none);
	}
	else
	{
		owner->error = qsmd_sync_initiate(&owner->socket, owner->identity, owner->peer, profile_test_callback, owner, 0U, qsmd_sync_kind_none);
	}

	return NULL;
}

/*! \brief Check exact-size private credential serialization and protected guard bytes.
* \return True if the record round trips without modifying its guard bytes.
*/
static bool profile_test_serialization(void)
{
	qsmd_client_verification_key pub = { 0U };
	qsmd_server_signature_key prv = { 0U };
	qsmd_server_signature_key restored = { 0U };
	uint8_t id[QSMD_KEYID_SIZE] = { 0x72U };
	uint8_t data[QSMD_SIGNATURE_KEY_SERIALIZED_SIZE + 2U] = { 0U };
	bool res;

	data[0U] = 0xA5U;
	data[sizeof(data) - 1U] = 0x5AU;
	qsmd_generate_keypair(&pub, &prv, id);
	qsmd_signature_key_serialize(data + 1U, &prv);
	qsmd_signature_key_deserialize(&restored, data + 1U);
	res = prv.expiration != 0U && restored.expiration == prv.expiration && data[0U] == 0xA5U && data[sizeof(data) - 1U] == 0x5AU &&
		qsc_intutils_verify(prv.config, restored.config, sizeof(prv.config)) == 0 && qsc_intutils_verify(prv.keyid, restored.keyid, sizeof(prv.keyid)) == 0 &&
		qsc_intutils_verify(prv.verkey, restored.verkey, sizeof(prv.verkey)) == 0 && qsc_intutils_verify(prv.sigkey, restored.sigkey, sizeof(prv.sigkey)) == 0;

	if (res == false)
	{
		puts("[FAIL] credential extent/round-trip mismatch");
	}

	qsc_memutils_secure_erase(&prv, sizeof(prv));
	qsc_memutils_secure_erase(&restored, sizeof(restored));
	qsc_memutils_secure_erase(data, sizeof(data));

	return res;
}

/*! \brief Run two independent native TCP owners on an ephemeral IPv4 loopback port.
* \return True when both peers authenticate, exchange data in four epochs, and confirm three ratchets.
*/
static bool profile_test_live(void)
{
	qsmd_server_signature_key initiator = { 0U };
	qsmd_server_signature_key responder = { 0U };
	qsmd_client_verification_key peer = { 0U };
	qsc_socket listener = { 0U };
	profile_test_owner clt = { 0U };
	profile_test_owner srv = { 0U };
	struct sockaddr_in addr = { 0U };
	socklen_t alen;
	pthread_t ct;
	pthread_t st;
	atomic_bool completion[2U];
	uint8_t iid[QSMD_KEYID_SIZE] = { 0x11U };
	bool res;
	bool server_started;
	bool client_started;

	res = false;
	server_started = false;
	client_started = false;
	listener.connection = QSC_UNINITIALIZED_SOCKET;
	clt.socket.connection = QSC_UNINITIALIZED_SOCKET;
	srv.socket.connection = QSC_UNINITIALIZED_SOCKET;
	atomic_init(&completion[0U], false);
	atomic_init(&completion[1U], false);
	test_responder_id[0U] = 0x22U;
	qsmd_generate_keypair(&test_initiator, &initiator, iid);
	qsmd_generate_keypair(&peer, &responder, test_responder_id);
	clt.identity = &initiator;
	clt.peer = &peer;
	clt.completion = completion;
	clt.sent = UINT64_MAX;
	clt.received = UINT64_MAX;
	clt.requested = UINT64_MAX;
	srv.identity = &responder;
	srv.completion = completion;
	srv.sent = UINT64_MAX;
	srv.received = UINT64_MAX;
	srv.requested = UINT64_MAX;
	srv.responder = true;
	alen = sizeof(addr);

	if (initiator.expiration != 0U && responder.expiration != 0U && qsc_socket_start_sockets() == true &&
		qsc_socket_create(&listener, qsc_socket_address_family_ipv4, qsc_socket_transport_stream, qsc_socket_protocol_tcp) == qsc_socket_exception_success &&
		qsc_socket_bind(&listener, "127.0.0.1", 0U) == qsc_socket_exception_success && qsc_socket_listen(&listener, 1) == qsc_socket_exception_success &&
		getsockname(listener.connection, (struct sockaddr*)&addr, &alen) == 0 &&
		qsc_socket_create(&clt.socket, qsc_socket_address_family_ipv4, qsc_socket_transport_stream, qsc_socket_protocol_tcp) == qsc_socket_exception_success &&
		qsc_socket_connect(&clt.socket, "127.0.0.1", ntohs(addr.sin_port)) == qsc_socket_exception_success &&
		qsc_socket_accept(&listener, &srv.socket) == qsc_socket_exception_success)
	{
		server_started = pthread_create(&st, NULL, profile_test_worker, &srv) == 0;

		if (server_started == true)
		{
			client_started = pthread_create(&ct, NULL, profile_test_worker, &clt) == 0;
		}
	}

	if (client_started == false && clt.socket.connection != QSC_UNINITIALIZED_SOCKET)
	{
		(void)qsc_socket_shut_down(&clt.socket, qsc_socket_shut_down_flag_both);
	}

	if (client_started == true)
	{
		(void)pthread_join(ct, NULL);
	}

	if (server_started == true)
	{
		(void)pthread_join(st, NULL);
	}

	/* A peer may observe EOF after both completion flags are set. */
	res = client_started == true && server_started == true && atomic_load(&completion[0U]) && atomic_load(&completion[1U]) &&
		clt.failed == false && srv.failed == false && clt.sent == 3U && clt.received == 3U && srv.sent == 3U && srv.received == 3U &&
		(clt.error == qsmd_error_none || clt.error == qsmd_error_receive_failure) && (srv.error == qsmd_error_none || srv.error == qsmd_error_receive_failure);

	printf("Live owners: client=%d server=%d epochs=%llu/%llu completed=%d/%d\n", (int)clt.error, (int)srv.error,
		(unsigned long long)clt.received, (unsigned long long)srv.received, (int)atomic_load(&completion[0U]), (int)atomic_load(&completion[1U]));

	if (listener.connection != QSC_UNINITIALIZED_SOCKET)
	{
		(void)qsc_socket_close_socket(&listener);
	}

	if (clt.socket.connection != QSC_UNINITIALIZED_SOCKET)
	{
		(void)qsc_socket_close_socket(&clt.socket);
	}

	if (srv.socket.connection != QSC_UNINITIALIZED_SOCKET)
	{
		(void)qsc_socket_close_socket(&srv.socket);
	}

	(void)qsc_socket_shut_down_sockets();
	qsc_memutils_secure_erase(&initiator, sizeof(initiator));
	qsc_memutils_secure_erase(&responder, sizeof(responder));

	return res;
}

/*! \brief Run the four named private profile tests sequentially.
* \return Zero if all tests pass; nonzero otherwise.
*/
int main(void)
{
	int failures;

	failures = 0;
	printf("QSMD private profile qualification: %s\n", QSMD_CONFIG_STRING);
	printf("KEM secret=%u pk=%u sk=%u ct=%u signature=%u\n", (unsigned)QSMD_ASYMMETRIC_SECRET_SIZE, (unsigned)QSMD_ASYMMETRIC_ENCAPSULATION_KEY_SIZE,
		(unsigned)QSMD_ASYMMETRIC_DECAPSULATION_KEY_SIZE, (unsigned)QSMD_ASYMMETRIC_CIPHER_TEXT_SIZE, (unsigned)QSMD_ASYMMETRIC_SIGNATURE_SIZE);
	fflush(stdout);

	if (qsmd_kex_test() == true)
	{
		puts("[PASS] native in-memory KEX");
	}
	else
	{
		puts("[FAIL] native in-memory KEX");
		++failures;
	}

	if (qsmd_certificate_encoding_test() == true)
	{
		puts("[PASS] public credential encoding");
	}
	else
	{
		puts("[FAIL] public credential encoding");
		++failures;
	}

	if (profile_test_serialization() == true)
	{
		puts("[PASS] exact private credential serialization");
	}
	else
	{
		puts("[FAIL] exact private credential serialization");
		++failures;
	}

	fflush(stdout);

	if (profile_test_live() == true)
	{
		puts("[PASS] TCP KEX and three synchronized ratchets, four application epochs");
	}
	else
	{
		puts("[FAIL] TCP KEX and three synchronized ratchets, four application epochs");
		++failures;
	}

	profile_test_responder_asymmetric = true;
	if (profile_test_live() == true)
	{
		puts("[PASS] responder-origin asymmetric ratchet: three asymmetric updates, four application epochs");
	}
	else
	{
		puts("[FAIL] responder-origin asymmetric ratchet or confirmation");
		++failures;
	}

	printf("Summary: %d/5 passed\n", 5 - failures);
	return failures;
}
