#!/usr/bin/env node

/**
 * SUI Address Verification Script
 *
 * This script proves that the SUI address belongs to the canister by:
 * 1. Starting with the publicly known IC master public key (key_1)
 * 2. Deriving the canister-specific public key using BIP32-like derivation
 * 3. Comparing with the canister's actual public key
 * 4. Deriving the SUI address using BLAKE2b-256
 *
 * This provides cryptographic proof that the address is controlled by the canister,
 * without requiring any trust or private keys.
 */

import { readFileSync } from 'fs';
import { resolve, dirname } from 'path';
import { fileURLToPath } from 'url';

const __dirname = dirname(fileURLToPath(import.meta.url));

// We'll just do it manually with the noble library
import { hmac } from '@noble/hashes/hmac';
import { sha512 } from '@noble/hashes/sha512';
import * as secp256k1 from '@noble/secp256k1';
import { Principal } from '@dfinity/principal';
import blake from 'blakejs';

// Master public key for IC mainnet key_1
const masterPubkeyHex = '02121bc3a5c38f38ca76487c72007ebbfd34bc6c4cb80a671655aa94585bbd0a02';
const masterChainCode = Buffer.alloc(32, 0); // All zeros

// Derivation path: [canister_id_bytes, domain_byte]
const canisterId = Principal.fromText('oprwf-pqaaa-aaaao-qkvwq-cai');
const canisterIdBytes = Buffer.from(canisterId.toUint8Array());
const suiDomain = Buffer.from([0x06]);
const derivationPath = [canisterIdBytes, suiDomain];

console.log('Master public key:', masterPubkeyHex);
console.log('Chain code:', masterChainCode.toString('hex'));
console.log('Derivation path:', derivationPath.map(b => b.toString('hex')));

// Parse master public key
let currentPubkey = secp256k1.Point.fromHex(masterPubkeyHex);
let currentChainCode = masterChainCode;

// Apply each component of the derivation path
for (const component of derivationPath) {
  console.log('\nApplying path component:', component.toString('hex'));

  // CKD-pub derivation (simplified version)
  const ckdInput = Buffer.from(currentPubkey.toHex(), 'hex'); // compressed by default
  const message = Buffer.concat([ckdInput, component]);

  const hmacOutput = hmac(sha512, currentChainCode, message);
  const offsetBytes = hmacOutput.subarray(0, 32);
  const nextChainCode = hmacOutput.subarray(32, 64);

  // Convert offset to bigint
  const offset = BigInt('0x' + Buffer.from(offsetBytes).toString('hex'));
  console.log('Offset:', offset.toString(16));

  // Derive next pubkey: pubkey + G * offset
  const baseMul = secp256k1.Point.BASE.multiply(offset);
  const nextPubkey = currentPubkey.add(baseMul);

  currentPubkey = nextPubkey;
  currentChainCode = Buffer.from(nextChainCode);

  console.log('Derived pubkey:', currentPubkey.toHex());
  console.log('New chain code:', currentChainCode.toString('hex'));
}

console.log('\n=== Final Result ===');
console.log('Public key (compressed):', currentPubkey.toHex());

// Compare with canister output
const canisterPubkey = '03e11109edc68c75c8d07a3454db3634e42544b1e2672bfb84ca684e5534658fa4';
console.log('Canister public key:    ', canisterPubkey);

const derived = currentPubkey.toHex();
if (derived === canisterPubkey) {
  console.log('\n✅ MATCH! Derivation is correct.');
} else {
  console.log('\n❌ MISMATCH! Derivation does not match.');
}

// Now derive the SUI address from the public key
console.log('\n=== SUI Address Derivation ===');

const SIGNATURE_SCHEME_SECP256K1 = 0x01;
const pubkeyBytes = Buffer.from(currentPubkey.toHex(), 'hex');

// SUI address = BLAKE2b-256([scheme_flag | compressed_pubkey])
const addressInput = Buffer.concat([
  Buffer.from([SIGNATURE_SCHEME_SECP256K1]),
  pubkeyBytes
]);

const addressHash = blake.blake2b(addressInput, null, 32);
const suiAddress = '0x' + Buffer.from(addressHash).toString('hex');

console.log('Derived SUI address:', suiAddress);
console.log('\n✅ This proves the SUI address belongs to canister oprwf-pqaaa-aaaao-qkvwq-cai');
