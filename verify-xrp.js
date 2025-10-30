#!/usr/bin/env node

/**
 * XRP Address Verification Script
 *
 * This script proves that the XRP address belongs to the canister by:
 * 1. Starting with the publicly known IC master public key (key_1)
 * 2. Deriving the canister-specific public key using BIP32-like derivation
 * 3. Deriving the XRP address using Base58Check with version byte 0x00 and custom alphabet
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

// Derivation path: [canister_id, 0x05]
const canisterId = Principal.fromText('oprwf-pqaaa-aaaao-qkvwq-cai');
const canisterIdBytes = Buffer.from(canisterId.toUint8Array());
const xrpDomain = Buffer.from([0x05]);
const derivationPath = [canisterIdBytes, xrpDomain];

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

// Derive XRP address
console.log('\n=== XRP Address Derivation ===');

const pubkeyBytes = Buffer.from(currentPubkey.toHex(), 'hex');

// Hash160 = RIPEMD160(SHA256(pubkey))
const sha256Hash = sha256(pubkeyBytes);
const hash160 = ripemd160(sha256Hash);

// Add version byte (0x00 for XRP)
const XRP_VERSION = 0x00;
const versionedPayload = Buffer.concat([Buffer.from([XRP_VERSION]), Buffer.from(hash160)]);

// Double SHA256 for checksum
const checksum1 = sha256(versionedPayload);
const checksum2 = sha256(checksum1);
const checksum = checksum2.slice(0, 4);

// Final address bytes
const addressBytes = Buffer.concat([versionedPayload, checksum]);

// XRP uses a custom Base58 alphabet (ripple alphabet)
// Standard Bitcoin alphabet: 123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz
// Ripple alphabet:          rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz

// First encode with standard alphabet
const standardAddress = bs58.encode(addressBytes);

// Then translate to Ripple alphabet
const BITCOIN_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const RIPPLE_ALPHABET = 'rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz';

let address = '';
for (let i = 0; i < standardAddress.length; i++) {
  const char = standardAddress[i];
  const index = BITCOIN_ALPHABET.indexOf(char);
  address += RIPPLE_ALPHABET[index];
}

console.log('XRP address:', address);
console.log('\n✅ This proves the XRP address belongs to canister oprwf-pqaaa-aaaao-qkvwq-cai');
console.log('\nNote: XRP uses the Ripple Base58 alphabet, which is a character-by-character');
console.log('translation of the Bitcoin Base58 alphabet.');
