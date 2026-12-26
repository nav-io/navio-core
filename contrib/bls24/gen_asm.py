#!/usr/bin/env python3
# Copyright (c) 2026 The Navio Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Generates src/bls24/asm_arith.h: straight-line 8-limb Montgomery
arithmetic for the BLS24-509 base field in GCC/Clang inline assembly.

    python3 contrib/bls24/gen_asm.py > src/bls24/asm_arith.h

Three routines per architecture, all branch-free and with a fixed
instruction sequence (the only data-dependent choice, the final
subtraction of p, is a csel/cmov):

  mont_mul : out = a b R^-1 mod p, a, b < p        (CIOS, fully reduced)
  mul_wide : out[16] = a b                         (schoolbook)
  redc     : out = T R^-1 mod p, T < p R           (fully reduced)

aarch64 uses mul/umulh with one adds/adcs carry chain per partial-product
half. x86-64 uses MULX with the two independent ADCX/ADOX carry chains and
needs BMI2 + ADX at run time (the caller checks CPUID).

Bounds (p < 2^509, R = 2^512): every running sum fits in nine limbs, so no
carry ever leaves the ninth word; see the comments in field.h.
"""

N = 8


def line(s):
    return '        "' + s + '\\n\\t"'


# ---------------------------------------------------------------- aarch64 --

def a64_header():
    return []


def a64_mont_mul():
    # x0 out, x1 a, x2 b, x3 p (p[0..7], then inv at p[8])
    A = ["x%d" % i for i in range(4, 12)]
    T = ["x12", "x13", "x14", "x15", "x16", "x17", "x19", "x20", "x21"]
    BI = "x22"
    INV = "x23"
    Q = ["x24", "x25", "x26", "x27"]
    L = []
    for j in range(0, N, 2):
        L.append("ldp %s, %s, [x1, #%d]" % (A[j], A[j + 1], 8 * j))
    L.append("ldr %s, [x3, #%d]" % (INV, 8 * N))
    t = list(T)
    for i in range(N):
        L.append("ldr %s, [x2, #%d]" % (BI, 8 * i))
        if i == 0:
            for j in range(N):
                L.append("mul %s, %s, %s" % (t[j], A[j], BI))
            # hi chain into t1..t8
            for g in range(2):
                for k in range(4):
                    L.append("umulh %s, %s, %s" % (Q[k], A[4 * g + k], BI))
                for k in range(4):
                    j = 4 * g + k
                    if j == 0:
                        L.append("adds %s, %s, %s" % (t[1], t[1], Q[k]))
                    elif j < N - 1:
                        L.append("adcs %s, %s, %s" % (t[j + 1], t[j + 1], Q[k]))
                    else:
                        L.append("adc %s, %s, xzr" % (t[N], Q[k]))
        else:
            # lo chain into t0..t7, carry into t8
            for g in range(2):
                for k in range(4):
                    L.append("mul %s, %s, %s" % (Q[k], A[4 * g + k], BI))
                for k in range(4):
                    j = 4 * g + k
                    op = "adds" if j == 0 else "adcs"
                    L.append("%s %s, %s, %s" % (op, t[j], t[j], Q[k]))
            L.append("adc %s, xzr, xzr" % t[N])
            for g in range(2):
                for k in range(4):
                    L.append("umulh %s, %s, %s" % (Q[k], A[4 * g + k], BI))
                for k in range(4):
                    j = 4 * g + k
                    if j == 0:
                        L.append("adds %s, %s, %s" % (t[1], t[1], Q[k]))
                    elif j < N - 1:
                        L.append("adcs %s, %s, %s" % (t[j + 1], t[j + 1], Q[k]))
                    else:
                        L.append("adc %s, %s, %s" % (t[N], t[N], Q[k]))
        # m = t0 * inv; t += m p
        L += a64_reduce_row(t, BI, INV, Q, "x3")
        t = t[1:] + t[:1]
    L += a64_final_sub(t[:N], A, Q, "x3", "x0")
    return L


def a64_reduce_row(t, M, INV, Q, P):
    L = ["mul %s, %s, %s" % (M, t[0], INV)]
    # lo chain into t0..t7 (t0 becomes 0), carry into t8
    for j in range(0, N, 2):
        L.append("ldp %s, %s, [%s, #%d]" % (Q[0], Q[1], P, 8 * j))
        L.append("mul %s, %s, %s" % (Q[2], M, Q[0]))
        L.append("mul %s, %s, %s" % (Q[3], M, Q[1]))
        L.append("%s %s, %s, %s" % ("adds" if j == 0 else "adcs", t[j], t[j], Q[2]))
        L.append("adcs %s, %s, %s" % (t[j + 1], t[j + 1], Q[3]))
    L.append("adc %s, %s, xzr" % (t[N], t[N]))
    # hi chain into t1..t8
    for j in range(0, N, 2):
        L.append("ldp %s, %s, [%s, #%d]" % (Q[0], Q[1], P, 8 * j))
        L.append("umulh %s, %s, %s" % (Q[2], M, Q[0]))
        L.append("umulh %s, %s, %s" % (Q[3], M, Q[1]))
        L.append("%s %s, %s, %s" % ("adds" if j == 0 else "adcs", t[j + 1], t[j + 1], Q[2]))
        if j + 2 < N:
            L.append("adcs %s, %s, %s" % (t[j + 2], t[j + 2], Q[3]))
        else:
            L.append("adc %s, %s, %s" % (t[N], t[N], Q[3]))
    return L


def a64_final_sub(t, S, Q, P, OUT):
    # s = t - p; keep t if that borrowed (carry clear: "lo")
    L = []
    for j in range(0, N, 2):
        L.append("ldp %s, %s, [%s, #%d]" % (Q[0], Q[1], P, 8 * j))
        L.append("%s %s, %s, %s" % ("subs" if j == 0 else "sbcs", S[j], t[j], Q[0]))
        L.append("sbcs %s, %s, %s" % (S[j + 1], t[j + 1], Q[1]))
    for j in range(N):
        L.append("csel %s, %s, %s, lo" % (S[j], t[j], S[j]))
    for j in range(0, N, 2):
        L.append("stp %s, %s, [%s, #%d]" % (S[j], S[j + 1], OUT, 8 * j))
    return L


def a64_mul_wide():
    # x0 out[16], x1 a, x2 b
    A = ["x%d" % i for i in range(4, 12)]
    T = ["x12", "x13", "x14", "x15", "x16", "x17", "x19", "x20", "x21"]
    BI = "x22"
    Q = ["x24", "x25", "x26", "x27"]
    L = []
    for j in range(0, N, 2):
        L.append("ldp %s, %s, [x1, #%d]" % (A[j], A[j + 1], 8 * j))
    t = list(T)
    for i in range(N):
        L.append("ldr %s, [x2, #%d]" % (BI, 8 * i))
        if i == 0:
            for j in range(N):
                L.append("mul %s, %s, %s" % (t[j], A[j], BI))
        else:
            for g in range(2):
                for k in range(4):
                    L.append("mul %s, %s, %s" % (Q[k], A[4 * g + k], BI))
                for k in range(4):
                    j = 4 * g + k
                    L.append("%s %s, %s, %s" % ("adds" if j == 0 else "adcs", t[j], t[j], Q[k]))
            L.append("adc %s, xzr, xzr" % t[N])
        for g in range(2):
            for k in range(4):
                L.append("umulh %s, %s, %s" % (Q[k], A[4 * g + k], BI))
            for k in range(4):
                j = 4 * g + k
                if j == 0:
                    L.append("adds %s, %s, %s" % (t[1], t[1], Q[k]))
                elif j < N - 1:
                    L.append("adcs %s, %s, %s" % (t[j + 1], t[j + 1], Q[k]))
                elif i == 0:
                    L.append("adc %s, %s, xzr" % (t[N], Q[k]))
                else:
                    L.append("adc %s, %s, %s" % (t[N], t[N], Q[k]))
        L.append("str %s, [x0, #%d]" % (t[0], 8 * i))
        t = t[1:] + t[:1]
    for j in range(0, N, 2):
        L.append("stp %s, %s, [x0, #%d]" % (t[j], t[j + 1], 8 * (N + j)))
    return L


def a64_redc():
    # x0 out, x1 T[16], x3 p (+inv)
    A = ["x%d" % i for i in range(4, 12)]
    T = ["x12", "x13", "x14", "x15", "x16", "x17", "x19", "x20", "x21"]
    M = "x22"
    INV = "x23"
    Q = ["x24", "x25", "x26", "x27"]
    L = []
    for j in range(0, N, 2):
        L.append("ldp %s, %s, [x1, #%d]" % (T[j], T[j + 1], 8 * j))
    L.append("ldr %s, [x3, #%d]" % (INV, 8 * N))
    t = list(T)
    for i in range(N):
        L.append("mov %s, xzr" % t[N])
        L += a64_reduce_row(t, M, INV, Q, "x3")
        t = t[1:] + t[:1]
    # + T_high (sum < 2p, no carry out)
    for j in range(0, N, 2):
        L.append("ldp %s, %s, [x1, #%d]" % (Q[0], Q[1], 8 * (N + j)))
        L.append("%s %s, %s, %s" % ("adds" if j == 0 else "adcs", t[j], t[j], Q[0]))
        L.append("adcs %s, %s, %s" % (t[j + 1], t[j + 1], Q[1]))
    L += a64_final_sub(t[:N], A, Q, "x3", "x0")
    return L


A64_CLOBBER = ['"x%d"' % i for i in list(range(4, 18)) + list(range(19, 28))] + ['"cc"', '"memory"']


def a64_func(name, sig, binds, body, inputs):
    out = ["inline void %s(%s)" % (name, sig), "{"]
    out += ["    " + b for b in binds]
    out.append("    __asm__ volatile(")
    out += [line(s) for s in body]
    out.append("        :")
    out.append("        : %s" % ", ".join(inputs))
    out.append("        : %s);" % ", ".join(A64_CLOBBER))
    out.append("}")
    return out


# ----------------------------------------------------------------- x86-64 --
# AT&T syntax. Registers: 9 accumulator limbs, rdx (MULX source), two
# product temporaries, a context pointer and the modulus pointer.

X_T = ["%r8", "%r9", "%r10", "%r11", "%r12", "%r13", "%r14", "%r15", "%rbx"]
X_LO = "%rax"
X_HI = "%rcx"
X_CTX = "%rsi"  # context: a[0..7] | b[8..15] | out
X_P = "%rdi"    # p[0..7] | inv


def x_row_mul(t, src_ptr, src_off):
    """t[0..8] += rdx * src[0..7] (the caller guarantees no overflow)."""
    L = []
    L.append("xorl %eax, %eax")  # clears CF and OF
    for j in range(N):
        L.append("mulxq %d(%s), %s, %s" % (src_off + 8 * j, src_ptr, X_LO, X_HI))
        L.append("adcxq %s, %s" % (X_LO, t[j]))
        L.append("adoxq %s, %s" % (X_HI, t[j + 1]))
    L.append("adcq $0, %s" % t[N])
    return L


def x_reduce_row(t):
    L = ["movq %s, %%rdx" % t[0], "imulq %d(%s), %%rdx" % (8 * N, X_P)]
    L += x_row_mul(t, X_P, 0)
    return L


def x_final_sub(t, ctx_off):
    # store t, s = t - p in the registers, restore t where that borrowed
    L = []
    for j in range(N):
        L.append("movq %s, %d(%s)" % (t[j], ctx_off + 8 * j, X_CTX))
    for j in range(N):
        L.append("%s %d(%s), %s" % ("subq" if j == 0 else "sbbq", 8 * j, X_P, t[j]))
    for j in range(N):
        L.append("cmovcq %d(%s), %s" % (ctx_off + 8 * j, X_CTX, t[j]))
    for j in range(N):
        L.append("movq %s, %d(%s)" % (t[j], ctx_off + 8 * j, X_CTX))
    return L


def x_mont_mul():
    # ctx: a at 0, b at 64; result written to ctx[0..7]
    L = []
    t = list(X_T)
    for j in range(N + 1):
        L.append("movq $0, %s" % t[j])
    for i in range(N):
        L.append("movq %d(%s), %%rdx" % (64 + 8 * i, X_CTX))
        L += x_row_mul(t, X_CTX, 0)
        L += x_reduce_row(t)
        # t[0] is now zero and becomes the next row's top limb
        t = t[1:] + t[:1]
    L += x_final_sub(t[:N], 0)
    return L


def x_mul_wide():
    # ctx = out[16] with b preloaded in out[8..15]; the a pointer is in the
    # p register. Row i stores out[i] (below b); the top half is written
    # after the last b limb has been read.
    L = []
    t = list(X_T)
    for j in range(N + 1):
        L.append("movq $0, %s" % t[j])
    for i in range(N):
        L.append("movq %d(%s), %%rdx" % (64 + 8 * i, X_CTX))
        L += x_row_mul(t, X_P, 0)
        L.append("movq %s, %d(%s)" % (t[0], 8 * i, X_CTX))
        L.append("movq $0, %s" % t[0])
        t = t[1:] + t[:1]
    for j in range(N):
        L.append("movq %s, %d(%s)" % (t[j], 8 * (N + j), X_CTX))
    return L


def x_redc():
    # ctx: T[16] at 0; result written to ctx[0..7]
    L = []
    t = list(X_T)
    for j in range(N):
        L.append("movq %d(%s), %s" % (8 * j, X_CTX, t[j]))
    L.append("movq $0, %s" % t[N])
    for i in range(N):
        L += x_reduce_row(t)
        t = t[1:] + t[:1]
    for j in range(N):
        L.append("%s %d(%s), %s" % ("addq" if j == 0 else "adcq", 64 + 8 * j, X_CTX, t[j]))
    L += x_final_sub(t[:N], 0)
    return L


X_CLOBBER = ['"rax"', '"rbx"', '"rcx"', '"rdx"', '"r8"', '"r9"', '"r10"', '"r11"', '"r12"', '"r13"', '"r14"', '"r15"', '"cc"', '"memory"']


def x_func(name, sig, body, pname="p"):
    if pname != "p":
        sig = sig.replace("const uint64_t* p", "const uint64_t* " + pname)
    out = ["inline void %s(%s)" % (name, sig), "{"]
    out.append("    __asm__ volatile(")
    out += [line(s.replace("%", "%%")) for s in body]
    out.append('        : "+S"(ctx)')
    out.append('        : "D"(%s)' % pname)
    out.append("        : %s);" % ", ".join(X_CLOBBER))
    out.append("}")
    return out


def main():
    o = []
    o.append("// Copyright (c) 2026 The Navio Core developers")
    o.append("// Distributed under the MIT software license, see the accompanying")
    o.append("// file COPYING or http://www.opensource.org/licenses/mit-license.php.")
    o.append("")
    o.append("// GENERATED by contrib/bls24/gen_asm.py -- do not edit by hand.")
    o.append("//")
    o.append("// 8-limb Montgomery arithmetic for the BLS24-509 base field in inline")
    o.append("// assembly. Straight-line code: no branches, no secret-dependent memory")
    o.append("// access; the final subtraction of p is selected with csel / cmov.")
    o.append("// field.h decides when these are used (BLS24_ASM_*), and the unit tests")
    o.append("// compare them against the portable C++ on random and boundary inputs.")
    o.append("")
    o.append("#ifndef NAVIO_BLS24_ASM_ARITH_H")
    o.append("#define NAVIO_BLS24_ASM_ARITH_H")
    o.append("")
    o.append("#include <bls24/limbs.h>")
    o.append("")
    o.append("#include <cstdint>")
    o.append("")
    o.append("#if defined(BLS24_ASM_AARCH64)")
    o.append("BLS24_NS_BEGIN")
    o.append("namespace asm_a64 {")
    o.append("")
    o.append("//! out = a b R^-1 mod p; p8 = {p[0..7], -p^-1 mod 2^64}.")
    o += a64_func("mont_mul", "uint64_t* out, const uint64_t* a, const uint64_t* b, const uint64_t* p8",
                  ['register uint64_t* x0 __asm__("x0") = out;',
                   'register const uint64_t* x1 __asm__("x1") = a;',
                   'register const uint64_t* x2 __asm__("x2") = b;',
                   'register const uint64_t* x3 __asm__("x3") = p8;'],
                  a64_mont_mul(), ['"r"(x0)', '"r"(x1)', '"r"(x2)', '"r"(x3)'])
    o.append("")
    o.append("//! out[0..15] = a b.")
    o += a64_func("mul_wide", "uint64_t* out, const uint64_t* a, const uint64_t* b",
                  ['register uint64_t* x0 __asm__("x0") = out;',
                   'register const uint64_t* x1 __asm__("x1") = a;',
                   'register const uint64_t* x2 __asm__("x2") = b;'],
                  a64_mul_wide(), ['"r"(x0)', '"r"(x1)', '"r"(x2)'])
    o.append("")
    o.append("//! out = T R^-1 mod p for T < p R.")
    o += a64_func("redc", "uint64_t* out, const uint64_t* T, const uint64_t* p8",
                  ['register uint64_t* x0 __asm__("x0") = out;',
                   'register const uint64_t* x1 __asm__("x1") = T;',
                   'register const uint64_t* x3 __asm__("x3") = p8;'],
                  a64_redc(), ['"r"(x0)', '"r"(x1)', '"r"(x3)'])
    o.append("")
    o.append("} // namespace asm_a64")
    o.append("BLS24_NS_END")
    o.append("#endif // BLS24_ASM_AARCH64")
    o.append("")
    o.append("#if defined(BLS24_ASM_X86_64)")
    o.append("BLS24_NS_BEGIN")
    o.append("namespace asm_x64 {")
    o.append("")
    o.append("//! Needs BMI2 + ADX. ctx[0..7] = a, ctx[8..15] = b; on return")
    o.append("//! ctx[0..7] = a b R^-1 mod p. p = {p[0..7], -p^-1 mod 2^64}.")
    o += x_func("mont_mul", "uint64_t* ctx, const uint64_t* p", x_mont_mul())
    o.append("")
    o.append("//! Needs BMI2 + ADX. ctx[8..15] = b on entry; on return")
    o.append("//! ctx[0..15] = a b.")
    o += x_func("mul_wide", "uint64_t* ctx, const uint64_t* p", x_mul_wide(), "a")
    o.append("")
    o.append("//! Needs BMI2 + ADX. ctx[0..15] = T < p R; on return")
    o.append("//! ctx[0..7] = T R^-1 mod p.")
    o += x_func("redc", "uint64_t* ctx, const uint64_t* p", x_redc())
    o.append("")
    o.append("} // namespace asm_x64")
    o.append("BLS24_NS_END")
    o.append("#endif // BLS24_ASM_X86_64")
    o.append("")
    o.append("#endif // NAVIO_BLS24_ASM_ARITH_H")
    print("\n".join(o))


if __name__ == "__main__":
    main()
