# Copyright (c) 2026 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

# BLS24-509 pairing library. Not linked into any consensus, node or wallet
# target; only the unit tests and bench_navio use it.
add_library(bls24 STATIC EXCLUDE_FROM_ALL
  bls_sig.cpp
  curve.cpp
  fields.cpp
  hash_to_curve.cpp
  msm.cpp
  pairing.cpp
)
target_include_directories(bls24
  PUBLIC
    $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/src>
)
target_link_libraries(bls24
  PRIVATE
    core_interface
  PUBLIC
    navio_crypto
    navio_util
)

# Same sources with the portable (no __int128) multiply forced, so the
# 32-bit fallback path is built and tested on 64-bit hosts too. The define
# is PRIVATE: a consumer that wants the portable namespace (only
# bls24_portable_tests.cpp) defines BLS24_FORCE_PORTABLE itself, so other
# TUs linking both libraries keep seeing the default build.
add_library(bls24_portable STATIC EXCLUDE_FROM_ALL
  bls_sig.cpp
  curve.cpp
  fields.cpp
  hash_to_curve.cpp
  msm.cpp
  pairing.cpp
)
target_compile_definitions(bls24_portable PRIVATE BLS24_FORCE_PORTABLE)
target_include_directories(bls24_portable
  PUBLIC
    $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/src>
)
target_link_libraries(bls24_portable
  PRIVATE
    core_interface
  PUBLIC
    navio_crypto
    navio_util
)

# Constant-time checks (see ctime_tests.cpp). Off by default; meaningful
# under valgrind memcheck, which needs valgrind/memcheck.h at build time.
option(BLS24_CTIME_TESTS "Build bls24_ctime_tests (run under valgrind)." OFF)
if(BLS24_CTIME_TESTS)
  if(BUILD_LIBBLSCT_ONLY)
    message(FATAL_ERROR "BLS24_CTIME_TESTS needs the blsct_bls24 library, which BUILD_LIBBLSCT_ONLY=ON does not build.")
  endif()
  include(CheckIncludeFileCXX)
  check_include_file_cxx(valgrind/memcheck.h HAVE_VALGRIND_MEMCHECK_H)
  # The library sources are compiled into the checker itself so that its
  # deliberate declassifications (detail::declassify) become valgrind
  # client requests.
  add_executable(bls24_ctime_tests
    ctime_tests.cpp
    bls_sig.cpp
    curve.cpp
    fields.cpp
    hash_to_curve.cpp
    msm.cpp
    pairing.cpp
  )
  target_include_directories(bls24_ctime_tests PRIVATE ${PROJECT_SOURCE_DIR}/src)
  # blsct_bls24 brings the arith backend, so the prover's MSM is checked too.
  # It is listed after the sources above, whose definitions therefore win.
  target_link_libraries(bls24_ctime_tests PRIVATE core_interface blsct_bls24 navio_crypto navio_util)
  if(HAVE_VALGRIND_MEMCHECK_H)
    target_compile_definitions(bls24_ctime_tests PRIVATE BLS24_CTIME_VALGRIND)
  endif()
endif()
