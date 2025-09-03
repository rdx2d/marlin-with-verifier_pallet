#[cfg(test)]
mod tests {
    use super::*;
    use super::core::*;

    #[test]
    fn test_verifier_core_basic() {
        let mut core = MarlinVerifierCore::new();
        assert_eq!(core.verifier_key_count(), 0);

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
        use super::core::field_utils::*;
        
        let element = FieldElement::from(42u64);
        let bytes = field_element_to_bytes(&element).unwrap();
        let recovered = field_element_from_bytes(&bytes).unwrap();
        
        assert_eq!(element, recovered);
    }

    #[test]
    fn test_serializable_types() {
        // Test SerializableVerifierKey
        let vk = SerializableVerifierKey {
            data: vec![1, 2, 3, 4, 5],
        };
        
        // Test encoding/decoding
        let encoded = codec::Encode::encode(&vk);
        let decoded: SerializableVerifierKey = codec::Decode::decode(&mut &encoded[..]).unwrap();
        assert_eq!(vk, decoded);

        // Test SerializableProof
        let proof = SerializableProof {
            data: vec![10, 20, 30, 40, 50],
        };
        
        let encoded = codec::Encode::encode(&proof);
        let decoded: SerializableProof = codec::Decode::decode(&mut &encoded[..]).unwrap();
        assert_eq!(proof, decoded);
    }

    #[test]
    fn test_verification_error_encoding() {
        use codec::{Encode, Decode};
        
        let error = VerificationError::ProofDeserializationFailed;
        let encoded = error.encode();
        let decoded: VerificationError = Decode::decode(&mut &encoded[..]).unwrap();
        assert_eq!(error, decoded);
    }

    #[test]
    fn test_proof_verification_with_dummy_data() {
        let mut core = MarlinVerifierCore::new();
        
        // Register a dummy verifier key
        let dummy_vk = SerializableVerifierKey {
            data: vec![1; 100], // This won't be a valid verifier key
        };
        let vk_id = core.register_verifier_key(dummy_vk);
        
        // Try to verify with dummy proof (this should fail)
        let dummy_proof = SerializableProof {
            data: vec![2; 100], // This won't be a valid proof
        };
        
        let dummy_public_input = vec![FieldElement::from(42u64)];
        
        let result = core.verify_proof(vk_id, &dummy_proof, &dummy_public_input);
        
        // This should fail because we're using dummy data
        assert!(result.is_err());
        match result {
            Err(VerificationError::VerifierKeyDeserializationFailed) |
            Err(VerificationError::ProofDeserializationFailed) => {
                // Expected - dummy data can't be deserialized
            },
            _ => panic!("Unexpected error type"),
        }
    }

    #[test]
    fn test_nonexistent_verifier_key() {
        let mut core = MarlinVerifierCore::new();
        
        let dummy_proof = SerializableProof {
            data: vec![1, 2, 3],
        };
        let dummy_public_input = vec![FieldElement::from(1u64)];
        
        let result = core.verify_proof(999, &dummy_proof, &dummy_public_input);
        assert_eq!(result, Err(VerificationError::VerifierKeyNotFound));
    }
}
