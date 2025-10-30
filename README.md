# XFusion Wallet Address Verification Scripts

These scripts provide **cryptographic proof** that the XFusion wallet addresses are derived from Internet Computer's threshold signature system. Anyone can run these scripts to independently verify address ownership without trusting any third party.

## 🔐 What This Proves

These verification scripts demonstrate that wallet addresses are:
- Derived from IC's **publicly known master keys**
- Generated using **deterministic cryptographic derivation**
- Bound to a specific **canister ID** (`oprwf-pqaaa-aaaao-qkvwq-cai`)
- **Mathematically verifiable** by anyone

**No trust required** - the math proves ownership.

## 📋 Prerequisites

```bash
npm install
```

Dependencies:
- `@noble/secp256k1` - Secp256k1 elliptic curve operations
- `@noble/ed25519` - Ed25519 curve operations
- `@noble/hashes` - Cryptographic hash functions
- `@dfinity/principal` - IC Principal encoding/decoding
- `bs58` - Base58 encoding
- `blakejs` - BLAKE2b hashing (for SUI)
- `js-sha3` - Keccak256 hashing (for EVM)

## 🚀 Quick Start

Run any verification script to prove an address belongs to the canister:

```bash
# Verify EVM address (Ethereum, BSC, Arbitrum, Hedera, HyperLiquid)
node verify-evm.js

# Verify Solana address
node verify-solana.js

# Verify SUI address
node verify-sui.js

# Verify Dogecoin address
node verify-doge.js

# Verify Litecoin address
node verify-ltc.js

# Verify XRP address
node verify-xrp.js
```

Each script will output:
- ✅ **MATCH!** if the derived address matches the canister's address
- ❌ **MISMATCH!** if verification fails (should never happen)

## 📊 Verified Addresses

All addresses below are for canister: `oprwf-pqaaa-aaaao-qkvwq-cai`

| Chain | Address | Script |
|-------|---------|--------|
| **EVM Chains** | `0x8fc131b8e008d8ca31efa29e2e6d4b4e72a8f21e` | `verify-evm.js` |
| **Solana** | `5kkJjNXLLwFF6WCuCG5cNsicFd4xJCYKgPitbaT6G8XJ` | `verify-solana.js` |
| **SUI** | `0x8fed3e9789487b3d039f22e53d3e89ad5fc67bc6e5ec5a154eae38884e97d5ce` | `verify-sui.js` |
| **Dogecoin** | `DH57UEYnSrpkV5YwNbtEuwznr8ffrDu2rT` | `verify-doge.js` |
| **Litecoin** | `LSpmyy3RE3h52GBUAXjxqnKQvw3TP5iLbr` | `verify-ltc.js` |
| **XRP** | `r3bF5kjb9PTrmTVJzPkCZmEe55gBBXm6pw` | `verify-xrp.js` |
| **ICP** | `oprwf-pqaaa-aaaao-qkvwq-cai` | Uses canister ID directly |

**Note:** The EVM address works on all EVM-compatible chains (Ethereum, BSC, Arbitrum, Hedera, HyperLiquid, etc.)

## 🔬 How It Works

### IC Threshold Signatures

Internet Computer uses **threshold signatures** where the private key is split across 28+ subnet nodes. No single node has the full key, making it impossible to steal.

### Master Public Keys

IC's master public keys are **publicly known** and published:

- **ECDSA (Secp256k1)** - `key_1`:
  ```
  02121bc3a5c38f38ca76487c72007ebbfd34bc6c4cb80a671655aa94585bbd0a02
  ```

- **Ed25519 (Schnorr)** - `key_1`:
  ```
  476374d9df3a8af28d3164dc2422cff894482eadd1295290b6d9ad92b2eeaa5c
  ```

### Derivation Process

Each address is derived using BIP32-like derivation:

```
derivation_path = [canister_id_bytes, domain_byte]
derived_key = master_key + derive(path)
address = format_for_chain(derived_key)
```

**Domain Bytes:**
- EVM chains: `0x01`
- Solana: `0x03`
- Dogecoin: `0x04`
- Litecoin: `0x05`
- XRP: `0x05`
- SUI: `0x06`

### Example: EVM Address Derivation

```javascript
// 1. Start with IC master public key (secp256k1)
const masterKey = "02121bc3a5c38f38ca76487c72007ebbfd34bc6c4cb80a671655aa94585bbd0a02";

// 2. Derive child key using [canister_id, 0x01]
const derivedKey = derive(masterKey, [canisterId, 0x01]);
// Result: 02ae75a8734cf3ddcb97e66ff2ed824f715c18ef3f893d2c2a67b56126dfc66ed0

// 3. Get uncompressed public key and hash with Keccak256
const uncompressed = decompress(derivedKey);
const hash = keccak256(uncompressed.slice(1)); // Remove 0x04 prefix

// 4. Take last 20 bytes as Ethereum address
const address = "0x" + hash.slice(-40);
// Result: 0x8fc131b8e008d8ca31efa29e2e6d4b4e72a8f21e
```

## 🎯 Chain-Specific Details

### EVM Chains (Ethereum, BSC, Arbitrum, etc.)
- **Curve:** Secp256k1
- **Derivation:** BIP32-like with HMAC-SHA512
- **Address:** Keccak256(uncompressed_pubkey)[last 20 bytes]

### Solana
- **Curve:** Ed25519
- **Derivation:** IC's custom HKDF-SHA512 (supports public key derivation!)
- **Address:** Base58-encoded public key

### SUI
- **Curve:** Secp256k1
- **Derivation:** BIP32-like with HMAC-SHA512
- **Address:** BLAKE2b-256([0x01 | compressed_pubkey])

### Dogecoin
- **Curve:** Secp256k1
- **Derivation:** BIP32-like with HMAC-SHA512
- **Address:** Base58Check with version byte `0x1E`

### Litecoin
- **Curve:** Secp256k1
- **Derivation:** BIP32-like with HMAC-SHA512
- **Address:** Base58Check with version byte `0x30`

### XRP
- **Curve:** Secp256k1
- **Derivation:** BIP32-like with HMAC-SHA512
- **Address:** Base58 with Ripple alphabet (custom charset)

## 🛡️ Security Guarantees

1. **Threshold Security**: Private keys are distributed across 28+ IC subnet nodes using threshold cryptography. No single entity can access them.

2. **Deterministic Derivation**: Same inputs always produce the same output. The derivation is mathematically verifiable.

3. **Public Key Derivation**: All derivation happens with public keys only. No private keys are used or exposed.

4. **Canister ID Binding**: Each canister gets unique addresses because the canister ID is part of the derivation path.

5. **Open Source**: All verification code is public and auditable.

## 📚 Additional Resources

- [Internet Computer Threshold ECDSA](https://internetcomputer.org/docs/current/developer-docs/smart-contracts/encryption/t-ecdsa)
- [IC Secp256k1 Library (Rust)](https://docs.rs/ic-secp256k1/)
- [IC Ed25519 Library (Rust)](https://docs.rs/ic-ed25519/)
- [SLIP-0010 Specification](https://github.com/satoshilabs/slips/blob/master/slip-0010.md)
- [BIP32 Hierarchical Deterministic Wallets](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki)

## 💡 Why This Matters

Traditional wallets require you to **trust** that:
- The wallet provider isn't stealing your keys
- Their infrastructure is secure
- They're showing you the correct addresses

With XFusion + IC threshold signatures, you can **mathematically prove**:
- ✅ Addresses belong to the canister
- ✅ No single party controls the private keys
- ✅ Derivation is deterministic and verifiable
- ✅ Anyone can audit the system

**Don't trust, verify.** 🔐

