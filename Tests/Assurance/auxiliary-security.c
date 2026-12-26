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
#include "logger.h"
#include "memutils.h"
#include "fileutils.h"
#include "stringutils.h"
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>


/*! \brief Report an individual qualified control group.
* \param name NUL-terminated name.
* \param result True only when the full group succeeded.
* \return One on success and zero on failure.
*/
static size_t report(const char* name, bool result)
{
	printf("%s: %s\n", name, result == true ? "PASS" : "FAIL");
	return result == true ? 1U : 0U;
}

/*! \brief Exercise exact header validation and reject incorrect field combinations.
* \return True when all tested rejections preserve the counter and the valid header advances once.
*/
static bool test_header_rejection(void)
{
	qsmd_connection_state state = { 0U };
	qsmd_network_packet packet = { 0U };
	uint8_t body[2U] = { 0U };
	bool res;

	state.exflag = qsmd_flag_connect_request;
	packet.pmessage = body;
	qsmd_header_create(&packet, qsmd_flag_connect_response, 0U, 1U);
	res = qsmd_header_validate(&state, &packet, qsmd_flag_connect_request, qsmd_flag_connect_response, 0U, 1U) == qsmd_error_none;
	res = (state.rxseq == 1U) && res;
	packet.sequence = 2U;
	res = (qsmd_header_validate(&state, &packet, qsmd_flag_connect_request, qsmd_flag_connect_response, 1U, 1U) == qsmd_error_packet_unsequenced) && res;
	packet.sequence = 1U;
	res = (qsmd_header_validate(&state, &packet, qsmd_flag_connect_request, qsmd_flag_connect_response, 1U, 2U) == qsmd_error_receive_failure) && res;
	packet.flag = qsmd_flag_exchange_response;
	res = (qsmd_header_validate(&state, &packet, qsmd_flag_connect_request, qsmd_flag_connect_response, 1U, 1U) == qsmd_error_invalid_request) && res;
	packet.flag = qsmd_flag_connect_response;
	res = (qsmd_header_validate(&state, &packet, qsmd_flag_exchange_request, qsmd_flag_connect_response, 1U, 1U) == qsmd_error_invalid_request) && res;
	packet.utctime = 0U;
	res = (qsmd_header_validate(&state, &packet, qsmd_flag_connect_request, qsmd_flag_connect_response, 1U, 1U) == qsmd_error_message_time_invalid) && res;
	res = (state.rxseq == 1U) && res;

	qsmd_packet_error_message(&packet, qsmd_error_receive_failure);
	res = (qsmd_header_validate(&state, &packet, qsmd_flag_connect_request, qsmd_flag_connect_response, 1U, 1U) == qsmd_error_receive_failure) && res;
	body[0U] = 0U;
	res = (qsmd_header_validate(&state, &packet, qsmd_flag_connect_request, qsmd_flag_connect_response, 1U, 1U) == qsmd_error_invalid_request) && res;
	body[0U] = 0xFFU;
	res = (qsmd_header_validate(&state, &packet, qsmd_flag_connect_request, qsmd_flag_connect_response, 1U, 1U) == qsmd_error_invalid_request) && res;
	return state.rxseq == 1U && res;
}

/*! \brief Verify no wrapping acceptance at the exhausted receive counter.
* \return True only when the helper rejects the exhausted counter without mutation.
*/
static bool test_header_exhaustion(void)
{
	qsmd_connection_state state = { 0U };
	qsmd_network_packet packet = { 0U };
	uint8_t body[1U] = { 0U };
	qsmd_errors status;

	state.exflag = qsmd_flag_connect_request;
	state.rxseq = UINT64_MAX;
	packet.pmessage = body;
	qsmd_header_create(&packet, qsmd_flag_connect_response, UINT64_MAX, 1U);
	status = qsmd_header_validate(&state, &packet, qsmd_flag_connect_request, qsmd_flag_connect_response, UINT64_MAX, 1U);

	if (status != qsmd_error_channel_down || state.rxseq != UINT64_MAX)
	{
		printf("  exhausted receive counter: status=%u, unchanged=%u\n", (unsigned int)status, (unsigned int)(state.rxseq == UINT64_MAX));
		return false;
	}

	return true;
}

/*! \brief Verify raw serialization for precisely sized, caller-owned input/output buffers.
* \return True for equal serialized fields and payload and successful zeroization.
* \note Deliberately does not claim raw capacity-less APIs accept untrusted extents.
*/
static bool test_stream_roundtrip(void)
{
	uint8_t data[4U] = { 0x13U, 0x42U, 0xA7U, 0x01U };
	uint8_t decoded[sizeof(data)] = { 0U };
	uint8_t stream[QSMD_HEADER_SIZE + sizeof(data)] = { 0U };
	qsmd_network_packet source = { 0U };
	qsmd_network_packet target = { 0U };
	bool res;

	source.pmessage = data;
	target.pmessage = decoded;
	qsmd_header_create(&source, qsmd_flag_encrypted_message, 9U, sizeof(data));
	res = qsmd_packet_to_stream(&source, stream) == sizeof(stream);
	res = qsmd_stream_to_packet(stream, &target) && res;
	res = (source.flag == target.flag && source.sequence == target.sequence && source.utctime == target.utctime &&
		source.msglen == target.msglen && qsc_memutils_are_equal(data, decoded, sizeof(data))) && res;
	qsmd_packet_clear(&target);
	res = (target.flag == qsmd_flag_none && target.msglen == 0U && target.sequence == 0U &&
		target.utctime == 0U && target.pmessage == decoded && qsc_memutils_zeroed(decoded, sizeof(decoded))) && res;
	qsmd_packet_clear(&target);

	return res;
}

/*! \brief Verify known and out-of-range diagnostic codes.
* \return True for expected bounded diagnostic lookups.
*/
static bool test_diagnostic_codes(void)
{
	return qsmd_error_to_string(qsmd_error_none) != NULL &&
		qsmd_error_to_string((qsmd_errors)0xFFU) == NULL &&
		qsmd_get_error_description((qsmd_messages)0U) != NULL &&
		qsmd_get_error_description((qsmd_messages)0xFFU) == NULL;
}

/*! \brief Exercise process-wide logger lifecycle using an exclusive temporary file.
* \return True if initialization, valid writes, bounded reads, reset and disable succeed.
*/
static bool test_logger_lifecycle(void)
{
	char dir[] = "/tmp/qsmp-pa02-XXXXXX";
	char path[QSC_SYSTEM_MAX_PATH] = { 0U };
	char content[2048U] = { 0U };
	size_t length;
	bool res;

	if (mkdtemp(dir) == NULL)
	{
		return false;
	}

	qsc_stringutils_copy_string(path, sizeof(path), dir);
	qsc_stringutils_concat_strings(path, sizeof(path), "/assurance.log");
	qsmd_logger_dispose();
	res = (qsmd_logger_exists() == false && qsmd_logger_size() == 0U && qsmd_logger_write("disabled") == false);
	qsmd_logger_initialize(path);
	res = qsmd_logger_exists() && res;
	length = qsmd_logger_size();
	res = (length > 0U && qsmd_logger_write("public synthetic note") == true) && res;
	res = (qsmd_logger_size() > length) && res;
	qsmd_logger_read(content, sizeof(content) - 1U);
	res = qsc_stringutils_string_contains(content, "public synthetic note") && res;
	qsmd_logger_print();
	qsmd_logger_reset();
	qsmd_logger_read(content, sizeof(content) - 1U);
	res = (qsmd_logger_size() > 0U && qsmd_logger_size() < length + 48U) && res;
	qsmd_logger_dispose();
	res = (qsmd_logger_write("disabled") == false && qsmd_logger_exists() == false) && res;
	(void)qsc_fileutils_delete(path);
	(void)rmdir(dir);

	return res;
}

/*! \brief Reject an empty or oversized log message without reporting a write.
* \return True only when both invalid messages return false and no file bytes are added.
*/
static bool test_logger_invalid_write(void)
{
	char dir[] = "/tmp/qsmp-pa02-XXXXXX";
	char path[QSC_SYSTEM_MAX_PATH] = { 0U };
	char oversized[QSMD_LOGGING_MESSAGE_MAX + 2U] = { 0U };
	size_t length;
	bool empty;
	bool large;
	bool unchanged;

	if (mkdtemp(dir) == NULL)
	{
		return false;
	}

	qsc_stringutils_copy_string(path, sizeof(path), dir);
	qsc_stringutils_concat_strings(path, sizeof(path), "/assurance.log");
	qsmd_logger_initialize(path);
	length = qsmd_logger_size();
	qsc_memutils_set_value(oversized, sizeof(oversized) - 1U, 0x41U);
	empty = qsmd_logger_write("");
	large = qsmd_logger_write(oversized);
	unchanged = qsmd_logger_size() == length;
	qsmd_logger_dispose();
	(void)qsc_fileutils_delete(path);
	(void)rmdir(dir);

	if (empty == true || large == true || unchanged == false || length == 0U)
	{
		printf("  invalid logger returns: empty=%u, oversized=%u, unchanged=%u\n", (unsigned int)empty, (unsigned int)large, (unsigned int)unchanged);
		return false;
	}
	return true;
}



/*! \brief Run the named supplemental native groups sequentially.
* \return EXIT_SUCCESS only if all groups pass.
*/
int main(void)
{
	size_t passed = 0U;

	printf("QSMD supplemental coverage and observed-finding regression tests\n");
	passed += report("Header acceptance and negative field paths", test_header_rejection());
	passed += report("Exhausted header receive counter", test_header_exhaustion());
	passed += report("Raw stream exact-extent and zeroization", test_stream_roundtrip());
	passed += report("Diagnostic lookup bounds", test_diagnostic_codes());
	passed += report("Logger lifecycle, retained output and disable", test_logger_lifecycle());
	passed += report("Invalid logger write status and file preservation", test_logger_invalid_write());
	
	printf("Summary: %zu/6 passed\n", passed);
	return passed == 6U ? EXIT_SUCCESS : EXIT_FAILURE;
}
