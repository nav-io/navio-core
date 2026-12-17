// Copyright (c) 2026 The Navio Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// BLS24-509 pairing library (umbrella header). See doc/bls24.md.
//
// Self-contained: depends only on crypto/sha256 and crypto/hmac_sha256 of
// the node. Nothing in validation, mempool or wallet uses it; it exists so a
// curve migration can be scheduled without first writing the library.

#ifndef NAVIO_BLS24_BLS24_H
#define NAVIO_BLS24_BLS24_H

#include <bls24/bls_sig.h>
#include <bls24/curve.h>
#include <bls24/fields.h>
#include <bls24/hash_to_curve.h>
#include <bls24/pairing.h>

#endif // NAVIO_BLS24_BLS24_H
