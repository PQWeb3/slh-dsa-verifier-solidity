// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PQWeb3
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
pragma solidity 0.8.37;

/**
 * @title SlhDsaSha2128s
 * @notice On-chain verifier for SLH-DSA-SHA2-128s signatures (FIPS 205).
 * @dev Verification only; no signing. Parameter set SLH-DSA-SHA2-128s:
 *      n = 16, h = 9, d = 7, a = 12, k = 14, w = 16.
 *
 *      FIPS 205 §9.3 / Algorithm 20 (slh_verify_internal):
 *        digest = H_msg(R, PK.seed, PK.root, M)
 *        (md, idx_tree, idx_leaf) = split(digest)
 *        PK_FORS = fors_pkFromSig(SIG_FORS, md, PK.seed, ADRS)
 *        accept  = ht_verify(PK_FORS, SIG_HT, PK.seed, idx_tree, idx_leaf, PK.root)
 *
 *      The caller must supply an already encoded M' (domain separation
 *      prefix and context string, if any, are prepended off-chain).
 *      This contract hashes the raw bytes of M' without adding any prefix.
 *
 *      Signature layout (7,856 bytes):
 *        [0, 16]      R (randomizer)                              FIPS 205 Alg. 20 L5
 *        [16, 2928]   FORS signature: 14 * (1 + 12) * 16 = 2,912 B  Alg. 17 L3
 *        [2928, 7856] 7 XMSS layers, 704 B each:                  Alg. 13 L2
 *                     35 * 16 WOTS+ chain values + 9 * 16 auth path
 *
 *      Implementation notes:
 *      - Entirely Yul in one `assembly ("memory-safe")` block.
 *      - One contiguous memory region, allocated once at `p`; `0x40`
 *        is bumped exactly once and never touched again.
 *      - Buffers are time-multiplexed: `inner`, `digest`, and the main
 *        loop overlay the same window in order; `message` is dead after
 *        `inner` and its memory is reclaimed by the main loop.
 *      - WOTS+ chains overwrite their own node with the SHA-256 output
 *        (zero-copy). The only explicit copy is `mcopy` inside
 *        `compress`, needed because the `path` scratch area must
 *        include PK.seed + low ADRS and overlaps the node results.
 */
contract SlhDsaSha2128s {
    /**
     * @notice Verifies an SLH-DSA-SHA2-128s signature over an opaque M'.
     * @dev Returns `false` (not revert) on bad input lengths or any
     *      SHA-256 precompile failure.  [FIPS 205 Alg. 20 L1-3]
     *
     * @param pk      The 32-byte public key, `PK.seed || PK.root`.
     * @param message The already encoded message M'.
     * @param sig     The 7,856-byte signature.
     * @return isValid Whether the signature is valid for the key and M'.
     */
    function verifySlhDsaSha2128s(
        bytes calldata pk,
        bytes calldata message,
        bytes calldata sig
    ) external view returns (bool isValid) {
        // [FIPS 205 Alg. 20 L1-3] |SIG| = (1 + k(1+a) + h + d*len) * n = 7856
        if (pk.length != 32 || sig.length != 7856) return false;

        assembly ("memory-safe") {
            // ============================================================
            // MEMORY LAYOUT
            //
            // One region at `p`. Size: SIZE = align32(max(48 + |M'|, 1292)).
            // `1292` is the main-loop high-water mark; `1312` is it
            // rounded up to 32. `mstore(0x40, ...)` is executed once.
            //
            // All hashes in the main loop are H(PK.seed, ADRS, data)
            // [FIPS 205 §7.1 / §5.1], so the region is laid out as:
            //     p+0  : PK.seed (n = 16 B)          -- fixed prefix
            //     p+16 : low ADRS bytes (up to 48 B) -- fixed prefix
            //     p+64 : ADRS high bytes / var. data -- overwritten per hash
            // The staticcall input always starts at `p`, so a single
            // call site can hash (prefix || data) without re-copying.
            //
            //   Offset          Size    Use                          Phase
            //   p+0   .. 16     16      PK.seed                      main loop
            //   p+0   .. 16     16      sig[0:16] (R)                entry inner/digest
            //   p+16  .. 48     32      pk                           entry inner
            //   p+16  .. 32     16      pk[0:16] = PK.seed           entry digest
            //   p+32  .. 64     32      inner                        entry digest
            //   p+48  .. 48+L   L       message                      entry inner (dead after)
            //   p+64  .. 86     22      ADRS high 22 B               main loop (overwritten each hash)
            //   p+64  .. 68     4       bytes4(0)                    entry digest (mstore writes 32 B, hash reads 4)
            //   p+85  .. 86     1       ADRS hash-address last byte  wots (j in [0,14])
            //   p+86  .. 102    16      hash node x                  path / f (overwritten each iter)
            //   p+102 .. 118    16      hash node other              path (overwritten each iter)
            //   p+86  .. 732    646     payload / compress input     main loop (max 646 B)
            //   p+732 .. 1292   560     nodes (35 * 16)              main loop
            //
            // ADRS encoding (FIPS 205 §2.5): the high 22 B (layer,
            // tree, type, keypair, chain, tree-height, tree-index) sit
            // at p+64..86 via `shl(80, ...)`; the single hash-address
            // byte (used by `chain`, Alg. 5 L3) is written at p+85.
            // Variable data always starts at p+86.
            //
            // Notes:
            // - `p+64..86` and `p+86..102` overlap `p+64..96` written by
            //   `mstore(add(p,64), ...)`; the extra bytes p+86..96 are
            //   immediately overwritten by the node store at p+86.
            // - `compress` writes `p+86..86+len` (len = 224 or 560),
            //   which lies inside the payload range `p+86..732`.
            //   `nodes` itself is not modified by `compress`.
            // - `path` scratch `p+86..118` is reused every iteration;
            //   it overlaps the payload area, which is safe because
            //   `path` is called before `compress` in each FORS/XMSS step.
            // ============================================================
            let p := mload(0x40)
            let need := add(48, message.length)               // entry hash needs 48 + |M'|
            if lt(need, 1292) { need := 1292 }               // 1292 = main-loop floor
            let SIZE := and(add(need, 31), not(31))          // align32 -> >= 1312
            mstore(0x40, add(p, SIZE))                       // ONE AND ONLY BUMP

            let nodes := add(p, 732)                         // 35 * 16 = 560 B
            let MASK := not(0xffffffffffffffffffffffffffffffff) // keep high 16 B (n=16)

            // ============================================================
            // STEP 1: inner = SHA256(R || pk || M')
            //
            // [FIPS 205 Alg. 20 L8, inner half of H_msg]
            //   H_msg(R, PK.seed, PK.root, M)
            //     = SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M))
            // Here `pk` (32 B) is exactly PK.seed || PK.root.
            //
            // Input [p, p+48+L]:
            //   p+0  .. 16   R      = sig[0:16]
            //   p+16 .. 48   pk     (32 B: PK.seed || PK.root)
            //   p+48 ..      M'     = message
            // ============================================================
            calldatacopy(p, sig.offset, 16)                  // p+0..16  R
            calldatacopy(add(p, 16), pk.offset, 32)          // p+16..48 pk
            calldatacopy(add(p, 48), message.offset, message.length) // p+48.. M'
            let inner
            {
                let inLen := add(48, message.length)
                if iszero(staticcall(gas(), 2, p, inLen, 0, 32)) {
                    mstore(0, 0) return(0, 32)               // return false
                }
                if iszero(eq(returndatasize(), 32)) {
                    mstore(0, 0) return(0, 32)
                }
                inner := mload(0)
            }
            // M' is now dead; its storage is reclaimed below.

            // ============================================================
            // STEP 2: digest = SHA256(R || PK.seed || inner || 0x00000000)
            //
            // [FIPS 205 Alg. 20 L8, outer half of H_msg]
            // Trailing 4 zero bytes are the fixed domain separator
            //   H_msg = SHA-256(R || PK.seed || inner || 0x00000000)
            //
            // Input [p, p+68]:
            //   p+0  .. 16   R        = sig[0:16]
            //   p+16 .. 32   PK.seed  = pk[0:16]
            //   p+32 .. 64   inner
            //   p+64 .. 68   0x00000000 (mstore writes 32 B; hash reads 4)
            // ============================================================
            calldatacopy(p, sig.offset, 16)                  // p+0..16  R
            calldatacopy(add(p, 16), pk.offset, 16)          // p+16..32 PK.seed
            mstore(add(p, 32), inner)                        // p+32..64 inner
            mstore(add(p, 64), 0)                            // p+64..68 bytes4(0)
            let digest
            {
                if iszero(staticcall(gas(), 2, p, 68, 0, 32)) {
                    mstore(0, 0) return(0, 32)
                }
                if iszero(eq(returndatasize(), 32)) {
                    mstore(0, 0) return(0, 32)
                }
                digest := mload(0)
            }

            // ============================================================
            // STEP 3: main-loop prefix + digest split
            //
            // [FIPS 205 Alg. 20 L9-13]
            //   md        = digest[0 : ceil(k*a/8)]           (FORS message digest)
            //   idx_tree  = toInt(digest[..], h - h/d) mod 2^(h-h/d)
            //   idx_leaf  = toInt(digest[..], h/d)     mod 2^(h/d)
            // With n=16, k=14, a=12, h=9, d=7:
            //   k*a/8 = 21 bytes; h/d -> 2 bytes, so tree is 54-bit, leaf 9-bit.
            //
            // Every hash in the main loop hashes the fixed prefix
            // PK.seed || low-ADRS (64 B) followed by the variable part.
            // Overwrites the entry-hash scratch at p+0..64.
            // ============================================================
            mstore(p, and(calldataload(pk.offset), MASK))    // p+0..16  PK.seed
            mstore(add(p, 16), 0)                            // p+16..48 ADRS low
            mstore(add(p, 48), 0)                            // p+48..64 ADRS low

            let tree := and(shr(32, digest), 18014398509481983) // 54-bit tree  [Alg. 20 L10]
            let leaf := and(shr(16, digest), 511)               // 9-bit leaf   [Alg. 20 L11]
            let x

            // ============================================================
            // FORS: k = 14 trees, each height a = 12.
            //
            // [FIPS 205 Alg. 20 L14-17 -> Algorithm 17 fors_pkFromSig]
            //
            // For each tree i:
            //   1. f = H(PK.seed || ADRS(tree=i, type=FORS_TREE, keypair)
            //          || sig_leaf)                              [Alg. 17 L3-6]
            //   2. auth path of height 12 -> tree root           [Alg. 17 L8-19]
            //   3. store root in nodes[i]
            // Then compress 14 roots -> x.                      [Alg. 17 L21-24]
            // ============================================================
            {
                // ADRS base: layer=0, tree, type=3 (FORS_TREE), keypair=leaf.
                let base := or(shl(104, tree), or(shl(96, 3), shl(64, leaf)))
                for { let i := 0 } lt(i, 14) { i := add(i, 1) } {
                    // FORS index: high 4 bits = tree i, low 12 bits = leaf idx
                    // (i-th 12-bit group of md).          [Alg. 17 L1, Alg. 4]
                    let idx := or(shl(12, i), and(shr(sub(256, mul(12, add(i,1))), digest), 4095))
                    let off := add(16, mul(208, i))      // i-th FORS item in sig: (1+a)*n = 208

                    // --- f: p+64=ADRS, p+86=leaf, hash(p,102) ---   [Alg. 17 L4-6]
                    mstore(add(p, 64), shl(80, or(base, idx)))              // p+64..86 ADRS
                    mstore(add(p, 86), and(calldataload(add(sig.offset, off)), MASK)) // p+86..102 leaf
                    if iszero(staticcall(gas(), 2, p, 102, 0, 32)) { mstore(0, 0) return(0, 32) }
                    if iszero(eq(returndatasize(), 32)) { mstore(0, 0) return(0, 32) }
                    let xf := and(mload(0), MASK)

                    // --- path(height=12): p+64=ADRS, p+86=x, p+102=other, hash(p,118) ---
                    // [FIPS 205 Alg. 17 L8-19]
                    {
                        let baseHi := shl(80, base)       // pre-shifted, reused each level
                        let xi := xf
                        let idxp := idx
                        for { let j := 0 } lt(j, 12) { j := add(j, 1) } {
                            // auth-path sibling j from sig        [Alg. 17 L7]
                            let other := and(calldataload(add(add(sig.offset, off), add(16, mul(j,16)))), MASK)
                            let right := and(idxp, 1)     // current bit
                            idxp := shr(1, idxp)          // move up one level
                            // ADRS: tree-height = j+1, tree-index = idxp  [Alg. 17 L9-14]
                            mstore(add(p, 64), or(baseHi, shl(80, or(shl(32, add(j,1)), idxp))))
                            switch right
                            case 0 {
                                mstore(add(p, 86), xi)          // p+86..102 left  = x
                                mstore(add(p, 102), other)      // p+102..118 right = sibling
                            }
                            default {
                                mstore(add(p, 86), other)       // p+86..102 left  = sibling
                                mstore(add(p, 102), xi)         // p+102..118 right = x
                            }
                            if iszero(staticcall(gas(), 2, p, 118, 0, 32)) { mstore(0, 0) return(0, 32) }
                            if iszero(eq(returndatasize(), 32)) { mstore(0, 0) return(0, 32) }
                            xi := and(mload(0), MASK)
                        }
                        mstore(add(nodes, mul(i, 16)), xi)      // p+732+i*16 root  [Alg. 17 L19]
                    }
                }
                // --- compress(224): p+64=ADRS, p+86..310=14 roots, hash(p,310) ---
                // [FIPS 205 Alg. 17 L21-24: T_k(PK.seed, forspkADRS, root),
                //  type = FORS_ROOTS (4), keypair = leaf]
                mstore(add(p, 64), shl(80, or(shl(104, tree), or(shl(96, 4), shl(64, leaf)))))
                mcopy(add(p, 86), nodes, 224)                   // only required copy
                if iszero(staticcall(gas(), 2, p, 310, 0, 32)) { mstore(0, 0) return(0, 32) }
                if iszero(eq(returndatasize(), 32)) { mstore(0, 0) return(0, 32) }
                x := and(mload(0), MASK)
            }

            // ============================================================
            // XMSS: d = 7 layers, each height h = 9.
            //
            // [FIPS 205 Alg. 13 ht_verify L2-10 -> Algorithm 11 xmss_pkFromSig]
            //
            // For each layer:
            //   1. WOTS+ (35 chains) -> xw                 [Alg. 11 L1-5, Alg. 8]
            //   2. auth path of height 9 -> layer root      [Alg. 11 L6-18]
            //   3. update tree/leaf from current tree value [Alg. 13 L5-7]
            // ============================================================
            for { let layer := 0 } lt(layer, 7) { layer := add(layer, 1) } {
                // ADRS base: layer, tree.              [Alg. 13 L8-9]
                let base := or(shl(168, layer), shl(104, tree))
                let off := add(2928, mul(704, layer))       // layer offset: (len+h)*n = 704

                // --- WOTS+: 35 chains of length 15 ---
                // [FIPS 205 Algorithm 8 wots_pkFromSig]
                // p+64=ADRS, p+85=j (hash-address), p+86=node, output overwrites p+86.
                let xw
                {
                    // Base-16 digits: 128-bit message (32 nibbles) + 3-nibble checksum.
                    // [FIPS 205 Alg. 8 L1-7]
                    let digits := shr(128, x)
                    let checksum := 0
                    for { let i := 0 } lt(i, 32) { i := add(i, 1) } {
                        checksum := add(checksum, sub(15, and(shr(sub(124, mul(4,i)), digits), 15)))
                    }
                    digits := or(shl(12, digits), checksum) // 35 nibbles total

                    for { let i := 0 } lt(i, 35) { i := add(i, 1) } {
                        let start := and(shr(sub(136, mul(4,i)), digits), 15)
                        // ADRS: chain address i; leaf = keypair.  [Alg. 8 L8-9]
                        mstore(add(p, 64), shl(80, or(or(base, shl(64, leaf)), shl(32, i))))
                        // Initial chain node at p+86 (overwritten in place).
                        mstore(add(p, 86), and(calldataload(add(add(sig.offset, off), mul(i,16))), MASK))
                        for { let j := start } lt(j, 15) { j := add(j, 1) } {
                            mstore8(add(p, 85), j)              // p+85 hash-address last byte
                            // [FIPS 205 Alg. 5 L3] ADRS.setHashAddress(j)
                            // SHA-256 output overwrites input node at p+86 (zero-copy).
                            if iszero(staticcall(gas(), 2, p, 102, add(p, 86), 32)) { mstore(0, 0) return(0, 32) }
                            if iszero(eq(returndatasize(), 32)) { mstore(0, 0) return(0, 32) }
                        }
                        mstore(add(nodes, mul(i,16)), and(mload(add(p, 86)), MASK)) // p+732+i*16
                    }
                    // --- compress(560): p+64=ADRS, p+86..646=35 nodes, hash(p,646) ---
                    // [FIPS 205 Alg. 8 L12-15: T_len(PK.seed, wotspkADRS, tmp),
                    //  type = WOTS_PK (1), keypair = leaf]
                    mstore(add(p, 64), shl(80, or(or(base, shl(64, leaf)), shl(96, 1))))
                    mcopy(add(p, 86), nodes, 560)           // only required copy
                    if iszero(staticcall(gas(), 2, p, 646, 0, 32)) { mstore(0, 0) return(0, 32) }
                    if iszero(eq(returndatasize(), 32)) { mstore(0, 0) return(0, 32) }
                    xw := and(mload(0), MASK)
                }

                // --- path(height=9): p+64=ADRS, p+86=x, p+102=other, hash(p,118) ---
                // [FIPS 205 Alg. 11 L6-18: node[0] <- wots_pkFromSig,
                //  then combine with AUTH[k] by tree-height k+1]
                {
                    // ADRS base: layer, tree, type=2 (XMSS_TREE).
                    let baseHi := shl(80, or(base, shl(96, 2)))
                    let xi := xw
                    let idxp := leaf
                    for { let j := 0 } lt(j, 9) { j := add(j, 1) } {
                        // auth-path sibling j from sig; WOTS+ occupies first 560 B.
                        let other := and(calldataload(add(add(sig.offset, off), add(560, mul(j,16)))), MASK)
                        let right := and(idxp, 1)
                        idxp := shr(1, idxp)
                        // ADRS: tree-height = j+1, tree-index = idxp  [Alg. 11 L9-14]
                        mstore(add(p, 64), or(baseHi, shl(80, or(shl(32, add(j,1)), idxp))))
                        switch right
                        case 0 {
                            mstore(add(p, 86), xi)              // p+86..102 left
                            mstore(add(p, 102), other)          // p+102..118 right
                        }
                        default {
                            mstore(add(p, 86), other)           // p+86..102 left
                            mstore(add(p, 102), xi)             // p+102..118 right
                        }
                        if iszero(staticcall(gas(), 2, p, 118, 0, 32)) { mstore(0, 0) return(0, 32) }
                        if iszero(eq(returndatasize(), 32)) { mstore(0, 0) return(0, 32) }
                        xi := and(mload(0), MASK)
                    }
                    x := xi
                }

                // [FIPS 205 Alg. 13 L5-7]:
                //   idx_leaf  = idx_tree mod 2^h
                //   idx_tree  = idx_tree >> h
                leaf := and(tree, 511)
                tree := shr(9, tree)
            }

            // [FIPS 205 Alg. 13 L11-15] compare top-layer root to PK.root.
            // PK.root is at pk+16.
            isValid := eq(x, and(calldataload(add(pk.offset, 16)), MASK))
        }
        return isValid;
    }
}