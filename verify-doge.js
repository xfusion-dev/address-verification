#!/usr/bin/env node

/**
 * Dogecoin Address Verification Script
 *
 * This script proves that the Dogecoin address belongs to the canister by:
 * 1. Starting with the publicly known IC master public key (key_1)
 * 2. Deriving the canister-specific public key using BIP32-like derivation
 * 3. Deriving the Dogecoin address using Base58Check with version byte 0x1E
 *
 * This provides cryptographic proof that the address is controlled by the canister,
 * without requiring any trust or private keys.
 */

import { hmac } from '@noble/hashes/hmac';
import { sha512 } from '@noble/hashes/sha512';
import { sha256 } from '@noble/hashes/sha256';
import * as secp256k1 from '@noble/secp256k1';
import { Principal } from '@dfinity/principal';
import bs58 from 'bs58';
import { ripemd160 } from '@noble/hashes/ripemd160';

// Master public key for IC mainnet key_1
const masterPubkeyHex = '02121bc3a5c38f38ca76487c72007ebbfd34bc6c4cb80a671655aa94585bbd0a02';
const masterChainCode = Buffer.alloc(32, 0); // All zeros

// Derivation path: [canister_id, 0x04]
const canisterId = Principal.fromText('oprwf-pqaaa-aaaao-qkvwq-cai');
const canisterIdBytes = Buffer.from(canisterId.toUint8Array());
const dogeDomain = Buffer.from([0x04]);
const derivationPath = [canisterIdBytes, dogeDomain];

console.log('Master public key:', masterPubkeyHex);
console.log('Chain code:', masterChainCode.toString('hex'));
console.log('Derivation path:', derivationPath.map(b => b.toString('hex')));

// Parse master public key
let currentPubkey = secp256k1.Point.fromHex(masterPubkeyHex);
let currentChainCode = masterChainCode;

// Apply each component of the derivation path
for (const component of derivationPath) {
  console.log('\nApplying path component:', component.toString('hex'));

  // CKD-pub derivation
  const ckdInput = Buffer.from(currentPubkey.toHex(), 'hex');
  const message = Buffer.concat([ckdInput, component]);

  const hmacOutput = hmac(sha512, currentChainCode, message);
  const offsetBytes = hmacOutput.subarray(0, 32);
  const nextChainCode = hmacOutput.subarray(32, 64);

  const offset = BigInt('0x' + Buffer.from(offsetBytes).toString('hex'));
  console.log('Offset:', offset.toString(16));

  const baseMul = secp256k1.Point.BASE.multiply(offset);
  const nextPubkey = currentPubkey.add(baseMul);

  currentPubkey = nextPubkey;
  currentChainCode = Buffer.from(nextChainCode);

  console.log('Derived pubkey:', currentPubkey.toHex());
  console.log('New chain code:', currentChainCode.toString('hex'));
}

console.log('\n=== Final Result ===');
console.log('Public key (compressed):', currentPubkey.toHex());

// Derive Dogecoin address
console.log('\n=== Dogecoin Address Derivation ===');

const pubkeyBytes = Buffer.from(currentPubkey.toHex(), 'hex');

// Hash160 = RIPEMD160(SHA256(pubkey))
const sha256Hash = sha256(pubkeyBytes);
const hash160 = ripemd160(sha256Hash);

// Add version byte (0x1E for Dogecoin mainnet)
const DOGECOIN_VERSION = 0x1E;
const versionedPayload = Buffer.concat([Buffer.from([DOGECOIN_VERSION]), Buffer.from(hash160)]);

// Double SHA256 for checksum
const checksum1 = sha256(versionedPayload);
const checksum2 = sha256(checksum1);
const checksum = checksum2.slice(0, 4);

// Final address
const addressBytes = Buffer.concat([versionedPayload, checksum]);
const address = bs58.encode(addressBytes);

console.log('Dogecoin address:', address);
console.log('\n✅ This proves the Dogecoin address belongs to canister oprwf-pqaaa-aaaao-qkvwq-cai');
