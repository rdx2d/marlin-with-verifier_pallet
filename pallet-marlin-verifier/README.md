# Marlin Verifier Pallet

A Substrate pallet that enables on-chain verification of Marlin zkSNARK proofs.

## Features

- Register Marlin verifier keys (root-only)
- Verify proofs on-chain with registered keys  
- Track verified proofs to prevent replay attacks
- Configurable size limits for proofs and keys
- Full `no_std` compatibility for WASM runtimes

## Configuration

```rust
impl pallet_marlin_verifier::Config for Runtime {
    type RuntimeEvent = RuntimeEvent;
    type WeightInfo = ();
    type MaxProofSize = MaxProofSize;
    type MaxVerifierKeySize = MaxVerifierKeySize;
    type MaxPublicInputSize = MaxPublicInputSize;
}
```

## Usage

Register a verifier key:
```rust
MarlinVerifier::register_verifier_key(origin, verifier_key_bytes)?;
```

Verify a proof:
```rust
MarlinVerifier::verify_proof(origin, key_id, proof_bytes, public_input)?;
```

## Building

```bash
# Standard build
cargo build --features std

# No-std build  
cargo build --no-default-features

# Run tests
cargo test --features std
```

## License

MIT/Apache-2.0
