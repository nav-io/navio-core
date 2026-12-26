# Copyright (c) 2026 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

# Standalone curve-size evaluation. NOT part of the node build: it fetches
# herumi/mcl (pinned) at configure time, which the node build never does.
#
#   cmake -S contrib/curve-eval -B build-curve-eval -DCMAKE_BUILD_TYPE=Release
#   cmake --build build-curve-eval -j
#   contrib/curve-eval/run.sh build-curve-eval
#
# mcl fixes the maximum field size at build time (MCL_FP_BIT) and picks the
# curve at run time, so two builds are made:
#   curve_eval_384  - MCL_FP_BIT=384, enough for BLS12-381 (the reference)
#   curve_eval_512  - MCL_FP_BIT=512, needed for BN462 and BLS12-461
#   curve_eval_576  - MCL_FP_BIT=576, needed for the BLS12-575 candidate
# BLS12-381 is measured on both so the cost of the wider build itself can be
# separated from the cost of the larger curve.

cmake_minimum_required(VERSION 3.22)
project(navio_curve_eval LANGUAGES C CXX)

include(ExternalProject)

# herumi/mcl v4.43 (2026-11-11). Pinned by commit, not by tag.
set(MCL_GIT_URL https://github.com/herumi/mcl.git)
set(MCL_GIT_COMMIT 50e4c6f2826de6b041f857caf9f253cc736ea926)

function(add_mcl_build fp_bit fr_bit)
  set(prefix ${CMAKE_BINARY_DIR}/mcl${fp_bit})
  # mcl ships its generated low-level code for <= 384-bit fields; wider
  # builds regenerate it (needs LLVM), see regen_mcl_wide.sh.
  if(fp_bit GREATER 384)
    set(patch_cmd ${CMAKE_CURRENT_SOURCE_DIR}/regen_mcl_wide.sh ${fp_bit})
  else()
    set(patch_cmd "")
  endif()
  ExternalProject_Add(mcl${fp_bit}
    GIT_REPOSITORY ${MCL_GIT_URL}
    GIT_TAG ${MCL_GIT_COMMIT}
    GIT_SHALLOW FALSE
    PATCH_COMMAND ${patch_cmd}
    PREFIX ${prefix}
    CMAKE_ARGS
      -DCMAKE_BUILD_TYPE=Release
      -DCMAKE_INSTALL_PREFIX=${prefix}/install
      -DCMAKE_OSX_SYSROOT=${CMAKE_OSX_SYSROOT}
      -DMCL_FP_BIT=${fp_bit}
      -DMCL_FR_BIT=${fr_bit}
      -DMCL_TEST_WITH_GMP=OFF
      -DMCL_BUILD_TESTING=OFF
      -DMCL_USE_GMP=OFF
    BUILD_BYPRODUCTS ${prefix}/install/lib/libmcl.a
  )
  add_executable(curve_eval_${fp_bit} curve_eval.cpp)
  add_dependencies(curve_eval_${fp_bit} mcl${fp_bit})
  target_compile_features(curve_eval_${fp_bit} PRIVATE cxx_std_17)
  target_compile_definitions(curve_eval_${fp_bit} PRIVATE MCL_FP_BIT=${fp_bit} MCL_FR_BIT=${fr_bit})
  target_include_directories(curve_eval_${fp_bit} PRIVATE ${prefix}/install/include)
  target_link_libraries(curve_eval_${fp_bit} PRIVATE ${prefix}/install/lib/libmcl.a)
endfunction()

add_mcl_build(384 256)
# BN462's group order is 462 bits, so Fr needs the wide build too.
add_mcl_build(512 512)
# BLS12-575 (doc/research/bls-curve-size-2026.md) has a 575-bit field and a
# 385-bit group order.
add_mcl_build(576 576)

# --- RELIC: curves mcl cannot host (G2 over Fp4 / Fp8) --------------------------
# RELIC fixes the curve at build time (FP_PRIME), so it is built once per
# curve, BLS12-381 included as the in-library reference. All three use the
# portable GMP backend (RELIC's assembly backends are x86-64 only) and the
# methods of RELIC's own pbc presets, so only RELIC-to-RELIC ratios are used.
# CFLAGS replaces RELIC's defaults (as its presets do), so RELIC's own
# assertions stay compiled in; with CHECK=OFF they are few and identical
# across the three builds. WSIZE=64 assumes a 64-bit host.
option(CURVE_EVAL_RELIC "Also build the RELIC-based benchmarks (needs GMP)" ON)
if(CURVE_EVAL_RELIC)
  find_path(GMP_INCLUDE_DIR gmp.h HINTS /opt/homebrew/include /usr/local/include REQUIRED)
  find_library(GMP_LIBRARY gmp HINTS /opt/homebrew/lib /usr/local/lib REQUIRED)
  get_filename_component(GMP_PREFIX ${GMP_INCLUDE_DIR} DIRECTORY)

  # relic-toolkit master, 2026-11-20. Pinned by commit (no recent release tag).
  set(RELIC_GIT_URL https://github.com/relic-toolkit/relic.git)
  set(RELIC_GIT_COMMIT 534a9a6472c26b19a594126f988ac25d69ad30d9)

  function(add_relic_build curve prime)
    set(prefix ${CMAKE_BINARY_DIR}/relic_${curve})
    ExternalProject_Add(relic_${curve}
      GIT_REPOSITORY ${RELIC_GIT_URL}
      GIT_TAG ${RELIC_GIT_COMMIT}
      GIT_SHALLOW FALSE
      PREFIX ${prefix}
      LIST_SEPARATOR |
      CMAKE_ARGS
        -DCMAKE_BUILD_TYPE=Release
        -DCMAKE_INSTALL_PREFIX=${prefix}/install
        -DCMAKE_OSX_SYSROOT=${CMAKE_OSX_SYSROOT}
        -DCMAKE_PREFIX_PATH=${GMP_PREFIX}
        -DCMAKE_POLICY_VERSION_MINIMUM=3.5
        -DWSIZE=64 -DARITH=gmp -DALLOC=AUTO -DCHECK=OFF -DVERBS=OFF
        -DSHLIB=OFF -DSTLIB=ON -DSTBIN=OFF -DTESTS=0 -DBENCH=0
        -DBN_PRECI=3072
        -DFP_PRIME=${prime} -DFP_QNRES=on
        -DFP_METHD=BASIC|COMBA|COMBA|MONTY|JMPDS|JMPDS|SLIDE
        -DFPX_METHD=INTEG|INTEG|LAZYR
        -DEP_METHD=JACOB|LWNAF|LWREG|SWIFT
        -DPP_METHD=LAZYR|OATEP
        "-DCFLAGS=-O3 -funroll-loops -fomit-frame-pointer -I${GMP_INCLUDE_DIR}"
      BUILD_BYPRODUCTS ${prefix}/install/lib/librelic_s.a
    )
    add_executable(relic_eval_${curve} relic_eval.c)
    add_dependencies(relic_eval_${curve} relic_${curve})
    target_compile_definitions(relic_eval_${curve} PRIVATE CURVE_NAME="${curve}")
    target_include_directories(relic_eval_${curve} PRIVATE ${prefix}/install/include/relic ${GMP_INCLUDE_DIR})
    target_link_libraries(relic_eval_${curve} PRIVATE ${prefix}/install/lib/librelic_s.a ${GMP_LIBRARY})
  endfunction()

  add_relic_build(bls12_381 381)
  add_relic_build(bls24_509 509)

  # Known-answer vectors for src/bls24 from the same RELIC build; see
  # gen_bls24_kats.sh, which also runs the Python cross-check (bls24_ref.py).
  set(relic_b24 ${CMAKE_BINARY_DIR}/relic_bls24_509/install)
  add_executable(relic_kat_bls24_509 relic_kat.c)
  add_dependencies(relic_kat_bls24_509 relic_bls24_509)
  target_include_directories(relic_kat_bls24_509 PRIVATE ${relic_b24}/include/relic ${GMP_INCLUDE_DIR})
  target_link_libraries(relic_kat_bls24_509 PRIVATE ${relic_b24}/lib/librelic_s.a ${GMP_LIBRARY})
  add_relic_build(bls48_575 575)
endif()
