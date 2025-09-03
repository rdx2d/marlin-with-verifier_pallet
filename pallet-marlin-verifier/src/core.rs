#![cfg_attr(not(feature = "std"), no_std)]

//! # Marlin Verifier Core
//!
//! A simplified core verifier for Marlin zkSNARK proofs that can work
//! in no_std environments and be easily integrated into Substrate pallets.

use ark_ff::PrimeField;
use ark_std::{vec::Vec, collections::BTreeMap};
use ark_serialize::{CanonicalSerialize, CanonicalDeserialize, SerializationError};
use codec::{Encode, Decode};
use scale_info::TypeInfo;

// Marlin imports
use ark_marlin::{
    Marlin, IndexVerifierKey, Proof, SimpleHashFiatShamirRng,
    Error as MarlinError,
};

// Type aliases for BLS12-381 and KZG10
pub type FieldElement = ark_bls12_381::Fr;
pub type PC = ark_poly_commit::kzg10::KZG10<ark_bls12_381::Bls12_381, ark_poly::univariate::DensePolynomial<FieldElement>>;
pub type MarlinInst = Marlin<FieldElement, PC, SimpleHashFiatShamirRng<blake2::Blake2s>>;

/// Errors that can occur during verification
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode, TypeInfo)]
pub enum VerificationError {
    /// Failed to deserialize the proof
    ProofDeserializationFailed,
    /// Failed to deserialize the verifier key
    VerifierKeyDeserializationFailed,
    /// Proof verification failed
    VerificationFailed,
    /// Invalid public input format
    InvalidPublicInput,
    /// Verifier key not found
    VerifierKeyNotFound,
}

/// A serializable verifier key
#[derive(Clone, PartialEq, Eq, Encode, Decode, TypeInfo)]
pub struct SerializableVerifierKey {
    /// The serialized verifier key bytes
    pub data: Vec<u8>,
}

impl SerializableVerifierKey {
    /// Create a new serializable verifier key from an IndexVerifierKey
    pub fn from_index_vk(vk: &IndexVerifierKey<FieldElement, PC>) -> Result<Self, SerializationError> {
        let mut data = Vec::new();
        vk.serialize(&mut data)?;
        Ok(Self { data })
    }

    /// Convert back to an IndexVerifierKey
    pub fn to_index_vk(&self) -> Result<IndexVerifierKey<FieldElement, PC>, SerializationError> {
        IndexVerifierKey::deserialize(&self.data[..])
    }
}

/// A serializable proof
#[derive(Clone, PartialEq, Eq, Encode, Decode, TypeInfo)]
pub struct SerializableProof {
    /// The serialized proof bytes
    pub data: Vec<u8>,
}

impl SerializableProof {
    /// Create a new serializable proof from a Proof
    pub fn from_proof(proof: &Proof<FieldElement, PC>) -> Result<Self, SerializationError> {
        let mut data = Vec::new();
        proof.serialize(&mut data)?;
        Ok(Self { data })
    }

    /// Convert back to a Proof
    pub fn to_proof(&self) -> Result<Proof<FieldElement, PC>, SerializationError> {
        Proof::deserialize(&self.data[..])
    }
}

/// Core verifier state management
pub struct MarlinVerifierCore {
    /// Registered verifier keys
    verifier_keys: BTreeMap<u32, SerializableVerifierKey>,
    /// Next verifier key ID
    next_vk_id: u32,
    /// Verified proof hashes
    verified_proofs: BTreeMap<Vec<u8>, bool>,
}

impl Default for MarlinVerifierCore {
    fn default() -> Self {
        Self::new()
    }
}

impl MarlinVerifierCore {
    /// Create a new verifier core
    pub fn new() -> Self {
        Self {
            verifier_keys: BTreeMap::new(),
            next_vk_id: 0,
            verified_proofs: BTreeMap::new(),
        }
    }

    /// Register a new verifier key
    pub fn register_verifier_key(&mut self, vk: SerializableVerifierKey) -> u32 {
        let id = self.next_vk_id;
        self.verifier_keys.insert(id, vk);
        self.next_vk_id += 1;
        id
    }

    /// Get a verifier key by ID
    pub fn get_verifier_key(&self, id: u32) -> Option<&SerializableVerifierKey> {
        self.verifier_keys.get(&id)
    }

    /// Verify a proof using the specified verifier key
    pub fn verify_proof(
        &mut self,
        verifier_key_id: u32,
        proof: &SerializableProof,
        public_input: &[FieldElement],
    ) -> Result<bool, VerificationError> {
        // Get the verifier key
        let serialized_vk = self.get_verifier_key(verifier_key_id)
            .ok_or(VerificationError::VerifierKeyNotFound)?;

        // Deserialize the verifier key
        let verifier_key = serialized_vk.to_index_vk()
            .map_err(|_| VerificationError::VerifierKeyDeserializationFailed)?;

        // Deserialize the proof
        let marlin_proof = proof.to_proof()
            .map_err(|_| VerificationError::ProofDeserializationFailed)?;

        // Create a deterministic RNG for verification
        let mut rng = ark_std::rand::rngs::StdRng::seed_from_u64(0);

        // Verify the proof
        let verification_result = MarlinInst::verify(
            &verifier_key,
            public_input,
            &marlin_proof,
            &mut rng,
        );

        // Store verification result
        let proof_hash = self.hash_proof(&proof.data);
        
        match verification_result {
            Ok(true) => {
                self.verified_proofs.insert(proof_hash, true);
                Ok(true)
            },
            Ok(false) => {
                self.verified_proofs.insert(proof_hash, false);
                Err(VerificationError::VerificationFailed)
            },
            Err(_) => {
                self.verified_proofs.insert(proof_hash, false);
                Err(VerificationError::VerificationFailed)
            }
        }
    }

    /// Check if a proof has been verified
    pub fn is_proof_verified(&self, proof_data: &[u8]) -> bool {
        let proof_hash = self.hash_proof(proof_data);
        self.verified_proofs.get(&proof_hash).copied().unwrap_or(false)
    }

    /// Get the number of registered verifier keys
    pub fn verifier_key_count(&self) -> u32 {
        self.next_vk_id
    }

    /// Simple hash function for proof data
    fn hash_proof(&self, data: &[u8]) -> Vec<u8> {
        use blake2::{Blake2s, Digest};
        let mut hasher = Blake2s::new();
        hasher.update(data);
        hasher.finalize().to_vec()
    }
}

/// Utility functions for converting between different field element representations
pub mod field_utils {
    use super::*;
    use ark_serialize::{CanonicalSerialize, CanonicalDeserialize};

    /// Serialize a field element to bytes
    pub fn field_element_to_bytes(element: &FieldElement) -> Result<Vec<u8>, SerializationError> {
        let mut bytes = Vec::new();
        element.serialize(&mut bytes)?;
        Ok(bytes)
    }

    /// Deserialize a field element from bytes
    pub fn field_element_from_bytes(bytes: &[u8]) -> Result<FieldElement, SerializationError> {
        FieldElement::deserialize(bytes)
    }

    /// Convert a vector of field elements to a vector of byte vectors
    pub fn field_elements_to_bytes_vec(elements: &[FieldElement]) -> Result<Vec<Vec<u8>>, SerializationError> {
        elements.iter()
            .map(field_element_to_bytes)
            .collect()
    }

    /// Convert a vector of byte vectors to a vector of field elements
    pub fn field_elements_from_bytes_vec(bytes_vec: &[Vec<u8>]) -> Result<Vec<FieldElement>, SerializationError> {
        bytes_vec.iter()
            .map(|bytes| field_element_from_bytes(bytes))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_verifier_core_creation() {
        let core = MarlinVerifierCore::new();
        assert_eq!(core.verifier_key_count(), 0);
    }

    #[test]
    fn test_verifier_key_registration() {
        let mut core = MarlinVerifierCore::new();
        
        // Create a dummy verifier key
        let dummy_vk = SerializableVerifierKey {
            data: vec![1, 2, 3, 4],
        };
        
        let vk_id = core.register_verifier_key(dummy_vk.clone());
        assert_eq!(vk_id, 0);
        assert_eq!(core.verifier_key_count(), 1);
        
        let retrieved_vk = core.get_verifier_key(vk_id);
        assert!(retrieved_vk.is_some());
        assert_eq!(retrieved_vk.unwrap(), &dummy_vk);
    }

    #[test]
    fn test_field_element_conversion() {
        use field_utils::*;
        
        let element = FieldElement::from(42u64);
        let bytes = field_element_to_bytes(&element).unwrap();
        let recovered = field_element_from_bytes(&bytes).unwrap();
        
        assert_eq!(element, recovered);
    }

    #[test]
    fn test_field_elements_vec_conversion() {
        use field_utils::*;
        
        let elements = vec![
            FieldElement::from(1u64),
            FieldElement::from(2u64),
            FieldElement::from(3u64),
        ];
        
        let bytes_vec = field_elements_to_bytes_vec(&elements).unwrap();
        let recovered = field_elements_from_bytes_vec(&bytes_vec).unwrap();
        
        assert_eq!(elements, recovered);
    }
}
