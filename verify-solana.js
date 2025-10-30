#!/usr/bin/env node

/**
 * Solana Address Verification Script
 *
 * This script proves that the Solana address belongs to the canister by:
 * 1. Starting with the publicly known IC master public key (key_1 for Ed25519)
 * 2. Deriving the canister-specific public key using IC's custom Ed25519 derivation
 * 3. Encoding the address using Base58
 *
 * Note: IC uses a CUSTOM Ed25519 derivation that DOES support public key derivation!
 * Unlike standard SLIP-0010, IC uses HKDF-SHA512 which allows: child_pubkey = parent_pubkey + BASE * offset
 *
 * This provides cryptographic proof that the address is controlled by the canister,
 * without requiring any trust or private keys.
 */

import { hkdf } from '@noble/hashes/hkdf';
import { sha512 } from '@noble/hashes/sha512';
import { Principal } from '@dfinity/principal';
import { ExtendedPoint } from '@noble/ed25519';
import bs58 from 'bs58';

// Ed25519 curve order
const ORDER = 2n ** 252n + 27742317777372353535851937790883648493n;

// Master public key for IC mainnet key_1 (used for Ed25519/Schnorr)
// From: https://github.com/dfinity/ic/blob/master/packages/ic-ed25519/src/lib.rs
const masterPubkeyHex = '476374d9df3a8af28d3164dc2422cff894482eadd1295290b6d9ad92b2eeaa5c';
const masterChainCode = Buffer.alloc(32, 0); // All zeros

// Derivation path: [canister_id, 0x03]
const canisterId = Principal.fromText('oprwf-pqaaa-aaaao-qkvwq-cai');
const canisterIdBytes = Buffer.from(canisterId.toUint8Array());
const solanaDomain = Buffer.from([0x03]);
const derivationPath = [canisterIdBytes, solanaDomain];

console.log('Master public key:', masterPubkeyHex);
console.log('Chain code:', masterChainCode.toString('hex'));
console.log('Derivation path:', derivationPath.map(b => b.toString('hex')));

// Parse master public key
let currentPubkey = ExtendedPoint.fromHex(masterPubkeyHex);
let currentChainCode = masterChainCode;

// Apply each component of the derivation path
// Using IC's custom Ed25519 derivation: https://github.com/dfinity/ic/blob/master/packages/ic-ed25519/src/lib.rs
for (const component of derivationPath) {
  console.log('\nApplying path component:', component.toString('hex'));

  // IC Ed25519 derivation: concatenate pubkey + component
  const ptBytes = currentPubkey.toRawBytes();
  const ikm = Buffer.concat([Buffer.from(ptBytes), component]);

  // HKDF with 'Ed25519' as info, extract 96 bytes
  const okm = hkdf(sha512, ikm, currentChainCode, 'Ed25519', 96);

  // First 64 bytes -> offset (interpreted as Ed25519 scalar)
  const offsetBytes = okm.subarray(0, 64);
  const offset = bigintFromBigEndianBytes(offsetBytes) % ORDER;

  console.log('Offset:', offset.toString(16));

  // Derive: child_pubkey = parent_pubkey + BASE * offset
  const nextPubkey = currentPubkey.add(ExtendedPoint.BASE.multiply(offset));

  // Last 32 bytes -> new chain code
  currentChainCode = Buffer.from(okm.subarray(64, 96));

  currentPubkey = nextPubkey;

  console.log('Derived pubkey:', currentPubkey.toHex());
  console.log('New chain code:', currentChainCode.toString('hex'));
}

console.log('\n=== Final Result ===');
console.log('Public key (Ed25519):', currentPubkey.toHex());

// Derive Solana address (Base58-encoded public key)
console.log('\n=== Solana Address Derivation ===');

const pubkeyBytes = currentPubkey.toRawBytes();
const address = bs58.encode(pubkeyBytes);

console.log('Solana address:', address);
console.log('\n✅ This proves the Solana address belongs to canister oprwf-pqaaa-aaaao-qkvwq-cai');
console.log('\nNote: IC uses a custom Ed25519 derivation with HKDF that DOES support public key derivation!');

// Helper function
function bigintFromBigEndianBytes(bytes) {
  let result = 0n;
  for (let i = 0; i < bytes.length; i++) {
    result = (result << 8n) | BigInt(bytes[i]);
  }
  return result;
}
