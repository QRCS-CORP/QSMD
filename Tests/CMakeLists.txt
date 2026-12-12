# Windows-portable native KEX, credential and validation tests.
# Network and concurrency qualification remain separate, on Linux only.

set(QSMP_NATIVE_PROFILE_LIST "1" CACHE STRING "Semicolon-separated profiles 1..12")

function(qsmp_register_native_test NAME)
    add_executable(${NAME}
        ${CMAKE_CURRENT_SOURCE_DIR}/Harness/qsmd-windows.c
        ${SOURCES}
    )
    target_include_directories(${NAME} PRIVATE ${CMAKE_SOURCE_DIR}/Source/QSMD)
    target_link_libraries(${NAME} PRIVATE ${QSMP_QSC_TARGET})
    if(WIN32)
        target_link_libraries(${NAME} PRIVATE ws2_32 bcrypt crypt32 advapi32)
    endif()
    if(MSVC)
        target_compile_options(${NAME} PRIVATE /W4)
    else()
        target_compile_options(${NAME} PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    target_compile_definitions(${NAME} PRIVATE QSMD_KEX_TEST_ENABLED QSMD_DEBUG_MODE ${ARGN})
    add_test(NAME ${NAME} COMMAND $<TARGET_FILE:${NAME}>)
    set_tests_properties(${NAME} PROPERTIES TIMEOUT 300)
endfunction()

qsmp_register_native_test(qsmd_windows_legacy)
foreach(PROFILE IN LISTS QSMP_NATIVE_PROFILE_LIST)
    if(NOT PROFILE MATCHES "^([1-9]|1[0-2])$")
        message(FATAL_ERROR "Invalid native profile: ${PROFILE}")
    endif()
    qsmp_register_native_test(qsmd_windows_profile_${PROFILE}
        QSMD_RATCHET_SYNC_INTEGRATION
        QSMD_PRIVATE_PROFILE=${PROFILE}
    )
endforeach()
