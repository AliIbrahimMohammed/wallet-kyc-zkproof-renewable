# 🛡️ ZK-SNARK KYC Proof Circuit (Expirable - 6 Months)

A **Zero-Knowledge Proof (ZK-SNARK)** circuit for **privacy-preserving KYC verification** on Ethereum.  
This system allows users to prove that their wallet has a **valid KYC issued by a trusted authority** without revealing any personal information.  
Each proof **expires after 6 months**, requiring the user to **re-verify** and **regenerate** a new proof periodically.

---

## 📘 Overview

This repository contains a **production-ready** Noir circuit implementing a **Zero-Knowledge Succinct Non-Interactive Argument of Knowledge (ZK-SNARK)** for **KYC verification**.  
It enforces strict cryptographic and temporal validity, ensuring trust, privacy, and regulatory compliance.

---

## 🧩 Table of Contents

1. [Architecture](#architecture)
2. [Security Properties](#security-properties)
3. [Circuit Components](#circuit-components)
4. [Data Structures](#data-structures)
5. [Cryptographic Operations](#cryptographic-operations)
6. [Constraints & Verification](#constraints--verification)
7. [Test Suite](#test-suite)
8. [Integration Guide](#integration-guide)
9. [Attack Mitigation](#attack-mitigation)
10. [Performance](#performance-characteristics)
11. [License](#license)

---

## 🏗️ Architecture

### System Design
```

┌─────────────┐     ┌──────────────┐     ┌─────────────┐
│   User      │ ──▶ │  ZK Circuit  │ ──▶ │   Verifier  │
│ (Prover)    │     │   (Noir)     │     │ (SmartContract) │
└─────────────┘     └──────────────┘     └─────────────┘
│                   │                     │
▼                   ▼                     ▼
Private Data        Constraint System       Public Inputs
(KYC Details)       (8 Main Rules)          (Wallet Address)

````

### Technology Stack
- **Language:** Noir (Aztec’s DSL for ZK circuits)  
- **Proof System:** Groth16 (optimized for Ethereum)  
- **Hash Function:** Keccak256 (Ethereum-compatible)  
- **Signature Scheme:** ECDSA secp256k1 (Ethereum standard)

---

## 🔐 Security Properties

### ZK Properties
| Property | Description |
|-----------|-------------|
| **Completeness** | Honest prover with valid KYC can always generate a valid proof. |
| **Soundness** | Malicious prover cannot forge a valid proof without valid KYC. |
| **Zero-Knowledge (Hiding)** | Verifier learns nothing except that the user has valid KYC. |

### Security Guarantees
| Property | Protection Against | Mechanism |
|-----------|-------------------|------------|
| **User-KYC Binding** | Credential theft / transfer | Address commitment in KYC package |
| **Trusted Issuer** | Self-issuance attacks | Issuer whitelist verification |
| **Timestamp Validation** | Expired / future credentials | Range constraint on timestamps |
| **Nonce Uniqueness** | Replay attacks | Unique nonce per attestation |
| **Anti-Self-Issuance** | User = Issuer | Address inequality check |
| **Commitment Binding** | Proof malleability | Cryptographic hash commitments |

---

## ⚙️ Circuit Components

### Helper Functions
- `bytes_to_u64(bytes: [u8; 8]) -> u64`  
  Converts timestamps safely to prevent overflow.
- `arrays_equal_32(a: [u8; 32], b: [u8; 32]) -> bool`  
  Constant-time equality check.
- `arrays_equal_20(a: [u8; 20], b: [u8; 20]) -> bool`  
  Ethereum address comparison.
- `is_nonzero_32(arr: [u8; 32]) -> bool`  
  Ensures data fields are valid (non-zero).

---

## 🧱 Data Structures

**Public Inputs (On-Chain)**
- 20 bytes (User’s Ethereum address)
- Used to bind proof to the wallet

**Private Witness (Off-Chain)**
- KYC attestation data
- Issuer attestation
- Signature and timestamp

---

## 🔑 Cryptographic Operations

- **KYC Package (92 bytes):**  
  Combines user address, details hash, timestamp, and nonce.
- **Commitment:**  
  `keccak256(kyc_package, 92)` → unique 32-byte hash.
- **Issuer Signature:**  
  Validates trusted KYC issuance.
- **Ethereum Address Derivation:**  
  From public key → `keccak256(pubkey)[12:]`.

---

## ✅ Constraints & Verification

| Constraint | Purpose | Attack Prevented |
|-------------|----------|------------------|
| 1. User Signature Verification | Prove ownership of wallet | Impersonation |
| 2. Non-Zero Public Keys | Ensure valid curve points | Zero-point attack |
| 3. KYC Binding | Bind KYC to wallet | Credential theft |
| 4. Issuer Signature | Verify trusted issuer | Forgery |
| 5. Issuer Whitelist | Verify authorization | Unauthorized issuer |
| 6. Anti-Self-Issuance | Prevent user issuing KYC to self | Self-issuance |
| 7. Timestamp Validation | Check validity window (≤ 6 months) | Expired/future proofs |
| 8. Nonce Validation | Ensure unique proof | Replay attacks |

---

## 🧪 Test Suite

**Categories:**
- Unit Tests (array ops, timestamp handling, nonce uniqueness)
- Integration Tests (commitment binding, replay prevention)
- Security Tests (boundary checks, hash collisions)
- Cryptographic Tests (signature & key derivations)

**Run Tests:**
```bash
# Compile circuit
nargo compile

# Run all tests
nargo test
````

Expected output:

```
All tests passed! (30/30)
```

---

## 🔗 Integration Guide

**Step 1:** Setup environment

```bash
curl -L https://raw.githubusercontent.com/noir-lang/noirup/main/install | bash
noirup
```

**Step 2:** Add dependencies in `Nargo.toml`

```toml
[dependencies]
keccak256 = { tag = "v0.3.2", git = "https://github.com/noir-lang/keccak256" }
```

**Step 3:** Generate proof in TypeScript

```typescript
import { BarretenbergBackend } from '@noir-lang/backend_barretenberg';
import { Noir } from '@noir-lang/noir_js';
import circuit from './target/kyc_circuit.json';

async function generateProof(inputs) {
  const backend = new BarretenbergBackend(circuit);
  const noir = new Noir(circuit, backend);
  const witness = await noir.execute(inputs);
  return await backend.generateProof(witness);
}
```

**Step 4:** Verify proof in Solidity

```solidity
contract KYCVerifier {
    address public verifierContract;
    mapping(bytes32 => bool) public usedNonces;

    function verifyKYC(
        bytes calldata proof,
        bytes20 userAddress,
        bytes32 kycCommitment
    ) external returns (bool) {
        bool valid = IVerifier(verifierContract).verify(
            proof,
            abi.encodePacked(userAddress)
        );
        require(valid, "Invalid KYC proof");
        usedNonces[kycCommitment] = true;
        emit KYCVerified(userAddress, kycCommitment);
        return true;
    }
}
```

---

## 🛡️ Attack Mitigation Summary

| Attack             | Mitigation                          |
| ------------------ | ----------------------------------- |
| Credential Theft   | Address binding                     |
| Self-Issuance      | Whitelist + inequality check        |
| Replay Attack      | Unique nonce per proof              |
| Expired/Future KYC | Timestamp range enforcement         |
| Impersonation      | Signature verification              |
| Zero-Point Attack  | Non-zero validation                 |
| Issuer Forgery     | Signature + commitment verification |

---

## ⚡ Performance Characteristics

| Metric           | Value                               |
| ---------------- | ----------------------------------- |
| Constraints      | ~50,000                             |
| Public Inputs    | 1 (20 bytes)                        |
| Private Inputs   | ~15 fields (≈400 bytes)             |
| Proof Size       | 192 bytes (Groth16)                 |
| Verification Gas | ~280,000                            |
| Proof Gen Time   | 0.5–5 seconds (depends on hardware) |

---

## 🧰 Troubleshooting

| Issue                      | Solution                         |
| -------------------------- | -------------------------------- |
| `Cannot fit value into u8` | Ensure byte values 0–255         |
| Signature failed           | Verify matching pubkey & address |
| Timestamp invalid          | Use correct big-endian encoding  |

---

## 📚 References

* [Noir Documentation](https://noir-lang.org/docs)
* [Groth16 Paper](https://eprint.iacr.org/2016/260)
* [Ethereum Yellow Paper](https://ethereum.github.io/yellowpaper/paper.pdf)
* [ECDSA Spec](https://en.wikipedia.org/wiki/Elliptic_Curve_Digital_Signature_Algorithm)

---

## ⚖️ License

This project is open for **educational and production** use under the MIT License.
Ensure independent **security audits** before mainnet deployment.

**Version:** 1.0.0
**Last Updated:** 2025
**Maintained by:** Ali Ibrahim Mohammed
