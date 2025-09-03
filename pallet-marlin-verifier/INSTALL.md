# Marlin Verifier Pallet

A Substrate pallet for on-chain Marlin zkSNARK proof verification.

## Prerequisites

- Rust 1.70+
- WebAssembly target: `rustup target add wasm32-unknown-unknown`

## Integration

Add to your runtime's `Cargo.toml`:

```toml
[dependencies]
pallet-marlin-verifier = { path = "path/to/pallet-marlin-verifier", default-features = false }

[features]
std = [
    # ... other pallets
    "pallet-marlin-verifier/std",
]
```

Configure in your runtime:

```rust
parameter_types! {
    pub const MaxProofSize: u32 = 1_048_576; // 1MB
    pub const MaxVerifierKeySize: u32 = 1_048_576; // 1MB
    pub const MaxPublicInputSize: u32 = 1000;
}

impl pallet_marlin_verifier::Config for Runtime {
    type RuntimeEvent = RuntimeEvent;
    type WeightInfo = pallet_marlin_verifier::weights::SubstrateWeight<Runtime>;
    type MaxProofSize = MaxProofSize;
    type MaxVerifierKeySize = MaxVerifierKeySize;
    type MaxPublicInputSize = MaxPublicInputSize;
}
```

## Usage

### 1. Generate Marlin Proof and Verifier Key

First, you need to generate a Marlin proof and verifier key. Here's a simplified example:

```rust
use ark_marlin::{Marlin, SimpleHashFiatShamirRng};
use ark_bls12_381::{Bls12_381, Fr};
use ark_poly_commit::kzg10::KZG10;
use ark_poly::univariate::DensePolynomial;
use blake2::Blake2s;

type FieldElement = Fr;
type PC = KZG10<Bls12_381, DensePolynomial<FieldElement>>;
type MarlinInst = Marlin<FieldElement, PC, SimpleHashFiatShamirRng<Blake2s>>;

// Your constraint system implementation
struct MyCircuit {
    // circuit parameters
}

impl ConstraintSynthesizer<FieldElement> for MyCircuit {
    fn generate_constraints(
        self,
        cs: ConstraintSystemRef<FieldElement>,
    ) -> Result<(), SynthesisError> {
        // implement your constraints
        Ok(())
    }
}

// Generate the universal SRS
let rng = &mut test_rng();
let max_degree = 1000;
let universal_srs = MarlinInst::universal_setup(max_degree, rng)?;

// Index the circuit
let circuit = MyCircuit { /* params */ };
let (index_pk, index_vk) = MarlinInst::index(&universal_srs, circuit.clone())?;

// Generate proof
let public_input = vec![/* your public inputs */];
let proof = MarlinInst::prove(&index_pk, circuit, &public_input, rng)?;

// Serialize verifier key and proof for storage
let vk_bytes = index_vk.serialize()?;
let proof_bytes = proof.serialize()?;
```

### 2. Register Verifier Key (Root Only)

```rust
use frame_support::dispatch::DispatchResult;

// Register the verifier key (requires root privileges)
let result: DispatchResult = pallet_marlin_verifier::Pallet::<Runtime>::register_verifier_key(
    frame_system::RawOrigin::Root.into(),
    vk_bytes, // serialized verifier key
);
```

### 3. Verify Proof

```rust
// Serialize public input (each field element as bytes)
let public_input_bytes: Vec<Vec<u8>> = public_input
    .iter()
    .map(|elem| elem.serialize())
    .collect()?;

// Verify the proof
let result: DispatchResult = pallet_marlin_verifier::Pallet::<Runtime>::verify_proof(
    frame_system::RawOrigin::Signed(account_id).into(),
    0, // verifier key ID (from registration)
    proof_bytes, // serialized proof
    public_input_bytes, // serialized public input
);

match result {
    Ok(()) => println!("Proof verified successfully!"),
    Err(e) => println!("Proof verification failed: {:?}", e),
}
```

### 4. Query Verification Status

```rust
// Check if a proof has been verified
let proof_hash = sp_runtime::traits::BlakeTwo256::hash(&proof_bytes);
let is_verified = pallet_marlin_verifier::Pallet::<Runtime>::is_proof_verified(&proof_hash);

// Get the number of registered verifier keys
let key_count = pallet_marlin_verifier::Pallet::<Runtime>::verifier_key_count();
```

## Frontend Integration

### Using Polkadot.js API

```javascript
// Register verifier key (sudo required)
const registerVkTx = api.tx.marlinVerifier.registerVerifierKey(verifierKeyBytes);
await api.tx.sudo.sudo(registerVkTx).signAndSend(sudoAccount);

// Verify proof
const verifyTx = api.tx.marlinVerifier.verifyProof(
    verifierKeyId,
    proofBytes,
    publicInputBytes
);
await verifyTx.signAndSend(userAccount);

// Listen for events
api.query.system.events((events) => {
    events.forEach((record) => {
        const { event } = record;
        if (api.events.marlinVerifier.ProofVerified.is(event)) {
            console.log('Proof verified:', event.data);
        }
    });
});
```

## Testing

Run the pallet tests:

```bash
cd pallet-marlin-verifier
cargo test --features std
```

Test compilation for different targets:

```bash
# Test std compilation
cargo check --features std

# Test no_std compilation
cargo check --no-default-features

# Test WASM compilation
cargo check --target wasm32-unknown-unknown --no-default-features
```

## Performance Considerations

1. **Proof Verification**: Marlin proof verification is computationally expensive. Consider the gas/weight limits in your runtime.

2. **Storage**: Verifier keys and proofs can be large. Set appropriate size limits based on your chain's requirements.

3. **Batch Verification**: For multiple proofs, consider implementing batch verification to improve efficiency.

## Security Notes

1. **Verifier Key Management**: Only trusted entities should be able to register verifier keys.

2. **Proof Replay**: The pallet tracks verified proofs to prevent replay attacks.

3. **Input Validation**: All inputs are validated for size and format before processing.

## Troubleshooting

### Common Issues

1. **Compilation Errors**: Ensure all Substrate dependencies are compatible versions.

2. **WASM Target Missing**: Add the WASM target with `rustup target add wasm32-unknown-unknown`.

3. **Weight Issues**: Adjust the weight calculations if proof verification times out.

4. **Serialization Errors**: Ensure proof and verifier key serialization format matches between generation and verification.

### Debug Mode

Enable debug logging in your node:

```bash
RUST_LOG=debug ./target/release/node-template --dev
```

## Advanced Usage

### Custom Polynomial Commitment Schemes

You can customize the polynomial commitment scheme by modifying the type aliases in `lib.rs`:

```rust
// Example: Using different curves or PC schemes
pub type FieldElement = ark_bn254::Fr; // Instead of BLS12-381
pub type PC = ark_poly_commit::ipa_pc::InnerProductArgPC<...>; // Instead of KZG10
```

### Runtime APIs

Implement runtime APIs for off-chain verification:

```rust
sp_api::decl_runtime_apis! {
    pub trait MarlinVerifierApi {
        fn verify_proof_offchain(
            verifier_key_id: u32,
            proof: Vec<u8>,
            public_input: Vec<Vec<u8>>,
        ) -> Result<bool, String>;
    }
}
```

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests
5. Submit a pull request

## License

This pallet is licensed under the same terms as the original Marlin library (MIT/Apache-2.0).
