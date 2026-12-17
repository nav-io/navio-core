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
# 32-bit fallback path is built and tested on 64-bit hosts too.
add_library(bls24_portable STATIC EXCLUDE_FROM_ALL
  bls_sig.cpp
  curve.cpp
  fields.cpp
  hash_to_curve.cpp
  pairing.cpp
)
target_compile_definitions(bls24_portable PUBLIC BLS24_FORCE_PORTABLE)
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
