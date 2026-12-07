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
    set(patch_cmd ${CMAKE_CURRENT_SOURCE_DIR}/regen_mcl_wide.sh)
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
