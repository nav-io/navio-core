// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Word-level primitives for the BLS24-509 library.
//
// All multi-precision code is built on three primitives: a 64x64->128 bit
// multiply-accumulate (mac), add-with-carry (adc) and subtract-with-borrow
// (sbb). The multiply comes in two interchangeable flavours selected by a
// policy type:
//   WideInt128   - uses unsigned __int128 (only if the compiler has it)
//   WidePortable - splits operands into 32-bit halves; works everywhere,
//                  including 32-bit targets without __int128.
// The library's default policy is WideInt128 when available, unless
// BLS24_FORCE_PORTABLE is defined. Field code is templated on the policy so
// the unit tests exercise both paths on every platform.
//
// Nothing here branches on data: carries are computed arithmetically.

#ifndef NAVIO_BLS24_LIMBS_H
#define NAVIO_BLS24_LIMBS_H

#include <cstddef>
#include <cstdint>

#if defined(BLS24_CTIME_VALGRIND)
#include <valgrind/memcheck.h>
#endif

// Inline-assembly field arithmetic (src/bls24/asm_arith.h) for the 8-limb
// base field: aarch64 always, x86-64 when the CPU has BMI2 + ADX (checked
// once at run time). Off for the portable build, under MemorySanitizer
// (which cannot see stores made by assembly) and with BLS24_NO_ASM.
#if defined(__has_feature)
#if __has_feature(memory_sanitizer)
#define BLS24_NO_ASM 1
#endif
#endif
#if !defined(BLS24_NO_ASM) && !defined(BLS24_FORCE_PORTABLE) && defined(__SIZEOF_INT128__) && (defined(__GNUC__) || defined(__clang__))
#if defined(__aarch64__)
#define BLS24_ASM_AARCH64 1
#elif defined(__x86_64__)
#define BLS24_ASM_X86_64 1
#include <cpuid.h>
#endif
#endif

// The whole library lives in an inline namespace named after the multiply
// policy, so a portable build (BLS24_FORCE_PORTABLE) and the default build
// can be linked into one binary (the unit tests do this) without clashes.
#if defined(__SIZEOF_INT128__) && !defined(BLS24_FORCE_PORTABLE)
#define BLS24_NS_BEGIN namespace bls24 { inline namespace int128 {
#else
#define BLS24_NS_BEGIN namespace bls24 { inline namespace portable {
#endif
#define BLS24_NS_END } }

BLS24_NS_BEGIN
namespace detail {

//! Portable 64x64 -> 128 multiplication through 32-bit halves.
struct WidePortable {
    static constexpr const char* kName = "portable";
    static inline void mul(uint64_t a, uint64_t b, uint64_t& lo, uint64_t& hi)
    {
        const uint64_t a0 = a & 0xffffffffu, a1 = a >> 32;
        const uint64_t b0 = b & 0xffffffffu, b1 = b >> 32;
        const uint64_t p00 = a0 * b0;
        const uint64_t p01 = a0 * b1;
        const uint64_t p10 = a1 * b0;
        const uint64_t p11 = a1 * b1;
        // middle = high half of p00 + low halves of p01/p10, fits in 34 bits
        const uint64_t mid = (p00 >> 32) + (p01 & 0xffffffffu) + (p10 & 0xffffffffu);
        lo = (p00 & 0xffffffffu) | (mid << 32);
        hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
    }
    //! returns low word of a*b + c + carry, carry <- high word (never overflows)
    static inline uint64_t mac(uint64_t a, uint64_t b, uint64_t c, uint64_t& carry)
    {
        uint64_t lo, hi;
        mul(a, b, lo, hi);
        lo += c;
        hi += (lo < c);
        lo += carry;
        hi += (lo < carry);
        carry = hi;
        return lo;
    }
};

#if defined(__SIZEOF_INT128__)
struct WideInt128 {
    static constexpr const char* kName = "int128";
    static inline void mul(uint64_t a, uint64_t b, uint64_t& lo, uint64_t& hi)
    {
        const unsigned __int128 t = (unsigned __int128)a * b;
        lo = (uint64_t)t;
        hi = (uint64_t)(t >> 64);
    }
    static inline uint64_t mac(uint64_t a, uint64_t b, uint64_t c, uint64_t& carry)
    {
        const unsigned __int128 t = (unsigned __int128)a * b + c + carry;
        carry = (uint64_t)(t >> 64);
        return (uint64_t)t;
    }
};
#endif

#if defined(__SIZEOF_INT128__) && !defined(BLS24_FORCE_PORTABLE)
using WideDefault = WideInt128;
#else
using WideDefault = WidePortable;
#endif

//! a + b + carry (carry in {0,1}); carry <- carry out.
inline uint64_t adc(uint64_t a, uint64_t b, uint64_t& carry)
{
#if defined(__has_builtin)
#if __has_builtin(__builtin_addcll)
    unsigned long long co;
    const uint64_t r0 = __builtin_addcll(a, b, carry, &co);
    carry = co;
    return r0;
#endif
#endif
    const uint64_t s = a + b;
    const uint64_t c1 = s < a;
    const uint64_t r = s + carry;
    const uint64_t c2 = r < s;
    carry = c1 | c2;
    return r;
}

//! a - b - borrow (borrow in {0,1}); borrow <- borrow out.
inline uint64_t sbb(uint64_t a, uint64_t b, uint64_t& borrow)
{
#if defined(__has_builtin)
#if __has_builtin(__builtin_subcll)
    unsigned long long bo;
    const uint64_t r0 = __builtin_subcll(a, b, borrow, &bo);
    borrow = bo;
    return r0;
#endif
#endif
    const uint64_t d = a - b;
    const uint64_t b1 = a < b;
    const uint64_t r = d - borrow;
    const uint64_t b2 = d < borrow;
    borrow = b1 | b2;
    return r;
}

#if defined(BLS24_ASM_X86_64)
//! BMI2 (MULX) and ADX (ADCX/ADOX), CPUID leaf 7 EBX bits 8 and 19.
inline bool cpu_has_bmi2_adx()
{
    unsigned a = 0, b = 0, c = 0, d = 0;
    if (!__get_cpuid_count(7, 0, &a, &b, &c, &d)) return false;
    return ((b >> 8) & 1) && ((b >> 19) & 1);
}
//! Read by every base-field multiplication. Zero-initialised before any
//! dynamic initialisation, so code running earlier takes the C++ path.
//! BLS24_ASSUME_ADX skips the CPUID check: valgrind's emulated CPU does not
//! report ADX, so the constant-time harness defines it to check the
//! assembly. Do not define it in builds for machines without ADX.
#if defined(BLS24_ASSUME_ADX)
inline const bool g_use_adx = true;
#else
inline const bool g_use_adx = cpu_has_bmi2_adx();
#endif
#endif

//! All-ones if x != 0, else zero. No branches.
inline uint64_t mask_nonzero(uint64_t x)
{
    return (uint64_t)0 - ((x | ((uint64_t)0 - x)) >> 63);
}

//! All-ones if b, else zero.
inline uint64_t mask_from_bool(bool b) { return (uint64_t)0 - (uint64_t)b; }

//! Hides a value from the optimizer so that mask arithmetic is not turned
//! back into a branch.
inline uint64_t value_barrier(uint64_t x)
{
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+r"(x));
#endif
    return x;
}

//! Marks a value derived from secrets as public before the library branches
//! on it deliberately (e.g. KeyGen's negligible-probability retry). A no-op
//! except in the constant-time checker build (src/bls24/ctime_tests.cpp).
inline void declassify(const void* p, size_t n)
{
#if defined(BLS24_CTIME_VALGRIND)
    (void)VALGRIND_MAKE_MEM_DEFINED(p, n);
#else
    (void)p;
    (void)n;
#endif
}

} // namespace detail
BLS24_NS_END

#endif // NAVIO_BLS24_LIMBS_H
