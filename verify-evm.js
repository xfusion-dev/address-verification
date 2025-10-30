#!/usr/bin/env node

/**
 * EVM Address Verification Script
 *
 * This script proves that EVM addresses belong to the canister by:
 * 1. Starting with the publicly known IC master public key (key_1)
 * 2. Deriving the canister-specific public key using BIP32-like derivation
 * 3. Deriving the EVM address using Keccak256
 *
 * This provides cryptographic proof that the address is controlled by the canister,
 * without requiring any trust or private keys.
 */

import { hmac } from '@noble/hashes/hmac';
import { sha512 } from '@noble/hashes/sha512';
import * as secp256k1 from '@noble/secp256k1';
import { Principal } from '@dfinity/principal';
import pkg from 'js-sha3';
const { keccak256 } = pkg;

// Master public key for IC mainnet key_1
const masterPubkeyHex = '02121bc3a5c38f38ca76487c72007ebbfd34bc6c4cb80a671655aa94585bbd0a02';
const masterChainCode = Buffer.alloc(32, 0); // All zeros

// Derivation path: [canister_id, 0x01]
const canisterId = Principal.fromText('oprwf-pqaaa-aaaao-qkvwq-cai');
const canisterIdBytes = Buffer.from(canisterId.toUint8Array());
const evmDomain = Buffer.from([0x01]);
const derivationPath = [canisterIdBytes, evmDomain];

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

// Now derive the EVM address from the public key
console.log('\n=== EVM Address Derivation ===');

// Decompress the public key manually
// secp256k1 equation: y^2 = x^3 + 7 (mod p)
const compressedHex = currentPubkey.toHex();
const compressedBytes = Buffer.from(compressedHex, 'hex');
const prefix = compressedBytes[0]; // 0x02 or 0x03
const x = BigInt('0x' + compressedBytes.slice(1).toString('hex'));

// secp256k1 curve parameters
const p = BigInt('0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F');
const b = BigInt(7);

// Calculate y^2 = x^3 + 7 (mod p)
const ySquared = (x ** 3n + b) % p;

// Calculate y using modular square root (Tonelli-Shanks would be proper, but we'll use simpler approach)
// For secp256k1, p ≡ 3 (mod 4), so we can use y = (y^2)^((p+1)/4) mod p
const y = modPow(ySquared, (p + 1n) / 4n, p);

// Choose the correct y based on the prefix (0x02 = even y, 0x03 = odd y)
const yFinal = (prefix === 0x02) === (y % 2n === 0n) ? y : p - y;

// Convert to bytes
const xBytes = bigIntToBytes(x, 32);
const yBytes = bigIntToBytes(yFinal, 32);

// Uncompressed public key (without 0x04 prefix)
const pubkeyUncompressed = Buffer.concat([xBytes, yBytes]);

// Keccak256 hash
const hash = keccak256(pubkeyUncompressed);

// EVM address = last 20 bytes
const address = '0x' + hash.slice(-40);

console.log('EVM address:', address);
console.log('\n✅ This proves the EVM address belongs to canister oprwf-pqaaa-aaaao-qkvwq-cai');

// Helper functions
function modPow(base, exponent, modulus) {
  if (modulus === 1n) return 0n;
  let result = 1n;
  base = base % modulus;
  while (exponent > 0n) {
    if (exponent % 2n === 1n) {
      result = (result * base) % modulus;
    }
    exponent = exponent / 2n;
    base = (base * base) % modulus;
  }
  return result;
}

function bigIntToBytes(num, length) {
  const hex = num.toString(16).padStart(length * 2, '0');
  return Buffer.from(hex, 'hex');
}
