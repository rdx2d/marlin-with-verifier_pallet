#![cfg_attr(not(feature = "std"), no_std)]

//! # Marlin Verifier Pallet
//!
//! A Substrate pallet that provides Marlin zkSNARK verification functionality
//! for use in Substrate runtimes. This pallet allows verification of Marlin proofs
//! on-chain in a no_std WASM environment.

// Core verifier functionality
pub mod core;
pub use core::*;

#[cfg(test)]
mod tests;

#[cfg(feature = "runtime-benchmarks")]
mod benchmarking;

pub mod weights;
pub use weights::*;

// Re-export important types
pub use ark_marlin::{Marlin, IndexVerifierKey, Proof, SimpleHashFiatShamirRng};
pub use ark_bls12_381::Fr as FieldElement;
pub use ark_poly_commit::kzg10::KZG10;

// When substrate feature is enabled, include the full pallet implementation
#[cfg(feature = "substrate")]
pub mod pallet {
    use super::*;
    use frame_support::{
        dispatch::{DispatchResult, DispatchResultWithPostInfo},
        pallet_prelude::*,
        traits::Get,
    };
    use frame_system::pallet_prelude::*;
    use sp_std::{vec::Vec, fmt::Debug};
    use codec::{Encode, Decode, MaxEncodedLen};
    use scale_info::TypeInfo;

    // Arkworks imports
    use ark_ff::PrimeField;
    use ark_std::rand::{CryptoRng, RngCore, SeedableRng};
    use ark_poly_commit::PolynomialCommitment;
    use ark_serialize::{CanonicalSerialize, CanonicalDeserialize};
    
    // Marlin imports
    use ark_marlin::{
        Marlin, IndexVerifierKey, Proof, SimpleHashFiatShamirRng,
        Error as MarlinError,
    };

    // Type aliases for common field and polynomial commitment scheme
    // These can be customized based on the specific curve and PC scheme used
    pub type FieldElement = ark_bls12_381::Fr;
    pub type PC = ark_poly_commit::kzg10::KZG10<ark_bls12_381::Bls12_381, ark_poly::univariate::DensePolynomial<FieldElement>>;
    pub type MarlinInst = Marlin<FieldElement, PC, SimpleHashFiatShamirRng<blake2::Blake2s>>;

    /// Serialized proof data that can be stored and transmitted
    #[derive(Clone, PartialEq, Eq, Encode, Decode, RuntimeDebug, TypeInfo, MaxEncodedLen)]
    #[scale_info(skip_type_params(T))]
    pub struct SerializedProof<T: Config> {
        /// The serialized proof bytes
        pub proof_data: BoundedVec<u8, T::MaxProofSize>,
    }

    /// Serialized verifier key data
    #[derive(Clone, PartialEq, Eq, Encode, Decode, RuntimeDebug, TypeInfo, MaxEncodedLen)]
    #[scale_info(skip_type_params(T))]
    pub struct SerializedVerifierKey<T: Config> {
        /// The serialized verifier key bytes
        pub vk_data: BoundedVec<u8, T::MaxVerifierKeySize>,
    }

    /// Configure the pallet by specifying the parameters and types on which it depends.
    #[pallet::config]
    pub trait Config: frame_system::Config {
        /// Because this pallet emits events, it depends on the runtime's definition of an event.
        type RuntimeEvent: From<Event<Self>> + IsType<<Self as frame_system::Config>::RuntimeEvent>;

        /// Weight information for extrinsics in this pallet.
        type WeightInfo: WeightInfo;

        /// Maximum size of a serialized proof
        #[pallet::constant]
        type MaxProofSize: Get<u32>;

        /// Maximum size of a serialized verifier key
        #[pallet::constant]
        type MaxVerifierKeySize: Get<u32>;

        /// Maximum size of public input vector
        #[pallet::constant]
        type MaxPublicInputSize: Get<u32>;
    }

    #[pallet::pallet]
    #[pallet::generate_store(pub(super) trait Store)]
    #[pallet::without_storage_info]
    pub struct Pallet<T>(_);

    /// Storage for verifier keys indexed by a unique identifier
    #[pallet::storage]
    #[pallet::getter(fn verifier_keys)]
    pub type VerifierKeys<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        u32, // verifier key id
        SerializedVerifierKey<T>,
        OptionQuery,
    >;

    /// Storage for tracking which proofs have been verified
    #[pallet::storage]
    #[pallet::getter(fn verified_proofs)]
    pub type VerifiedProofs<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        T::Hash, // proof hash
        bool,
        ValueQuery,
    >;

    /// Counter for verifier key IDs
    #[pallet::storage]
    #[pallet::getter(fn next_verifier_key_id)]
    pub type NextVerifierKeyId<T: Config> = StorageValue<_, u32, ValueQuery>;

    // Pallets use events to inform users when important changes are made.
    #[pallet::event]
    #[pallet::generate_deposit(pub(super) fn deposit_event)]
    pub enum Event<T: Config> {
        /// A verifier key was registered. [verifier_key_id]
        VerifierKeyRegistered { verifier_key_id: u32 },
        /// A proof was successfully verified. [proof_hash, verifier_key_id]
        ProofVerified { proof_hash: T::Hash, verifier_key_id: u32 },
        /// A proof verification failed. [proof_hash, verifier_key_id]
        ProofVerificationFailed { proof_hash: T::Hash, verifier_key_id: u32 },
    }

    // Errors inform users that something went wrong.
    #[pallet::error]
    pub enum Error<T> {
        /// The verifier key was not found
        VerifierKeyNotFound,
        /// The proof is too large
        ProofTooLarge,
        /// The verifier key is too large
        VerifierKeyTooLarge,
        /// The public input is too large
        PublicInputTooLarge,
        /// Failed to deserialize the proof
        ProofDeserializationFailed,
        /// Failed to deserialize the verifier key
        VerifierKeyDeserializationFailed,
        /// Proof verification failed
        VerificationFailed,
        /// Invalid public input format
        InvalidPublicInput,
    }

    #[pallet::call]
    impl<T: Config> Pallet<T> {
        /// Register a new verifier key
        ///
        /// # Arguments
        /// * `origin` - The origin of the call
        /// * `verifier_key_data` - The serialized verifier key
        #[pallet::call_index(0)]
        #[pallet::weight(T::WeightInfo::register_verifier_key())]
        pub fn register_verifier_key(
            origin: OriginFor<T>,
            verifier_key_data: Vec<u8>,
        ) -> DispatchResult {
            ensure_root(origin)?;

            ensure!(
                verifier_key_data.len() <= T::MaxVerifierKeySize::get() as usize,
                Error::<T>::VerifierKeyTooLarge
            );

            let verifier_key_id = Self::next_verifier_key_id();
            let bounded_data = BoundedVec::try_from(verifier_key_data)
                .map_err(|_| Error::<T>::VerifierKeyTooLarge)?;

            let serialized_vk = SerializedVerifierKey {
                vk_data: bounded_data,
            };

            VerifierKeys::<T>::insert(&verifier_key_id, &serialized_vk);
            NextVerifierKeyId::<T>::mutate(|id| *id += 1);

            Self::deposit_event(Event::VerifierKeyRegistered { verifier_key_id });

            Ok(())
        }

        /// Verify a Marlin proof
        ///
        /// # Arguments
        /// * `origin` - The origin of the call
        /// * `verifier_key_id` - The ID of the verifier key to use
        /// * `proof_data` - The serialized proof
        /// * `public_input` - The public input for the proof
        #[pallet::call_index(1)]
        #[pallet::weight(T::WeightInfo::verify_proof())]
        pub fn verify_proof(
            origin: OriginFor<T>,
            verifier_key_id: u32,
            proof_data: Vec<u8>,
            public_input: Vec<Vec<u8>>, // Vec of field element bytes
        ) -> DispatchResult {
            let _who = ensure_signed(origin)?;

            ensure!(
                proof_data.len() <= T::MaxProofSize::get() as usize,
                Error::<T>::ProofTooLarge
            );

            ensure!(
                public_input.len() <= T::MaxPublicInputSize::get() as usize,
                Error::<T>::PublicInputTooLarge
            );

            // Get the verifier key
            let serialized_vk = Self::verifier_keys(&verifier_key_id)
                .ok_or(Error::<T>::VerifierKeyNotFound)?;

            // Deserialize the verifier key
            let verifier_key: IndexVerifierKey<FieldElement, PC> = 
                IndexVerifierKey::deserialize(&serialized_vk.vk_data[..])
                    .map_err(|_| Error::<T>::VerifierKeyDeserializationFailed)?;

            // Deserialize the proof
            let proof: Proof<FieldElement, PC> = 
                Proof::deserialize(&proof_data[..])
                    .map_err(|_| Error::<T>::ProofDeserializationFailed)?;

            // Parse public input
            let mut parsed_public_input = Vec::new();
            for input_bytes in public_input {
                let field_element = FieldElement::deserialize(&input_bytes[..])
                    .map_err(|_| Error::<T>::InvalidPublicInput)?;
                parsed_public_input.push(field_element);
            }

            // Create a deterministic RNG for verification
            // In a real implementation, you might want to use a different source of randomness
            let mut rng = ark_std::rand::rngs::StdRng::seed_from_u64(0);

            // Verify the proof
            let verification_result = MarlinInst::verify(
                &verifier_key,
                &parsed_public_input,
                &proof,
                &mut rng,
            );

            let proof_hash = T::Hashing::hash(&proof_data);

            match verification_result {
                Ok(true) => {
                    VerifiedProofs::<T>::insert(&proof_hash, true);
                    Self::deposit_event(Event::ProofVerified { 
                        proof_hash, 
                        verifier_key_id 
                    });
                    Ok(())
                },
                Ok(false) => {
                    Self::deposit_event(Event::ProofVerificationFailed { 
                        proof_hash, 
                        verifier_key_id 
                    });
                    Err(Error::<T>::VerificationFailed.into())
                },
                Err(_) => {
                    Self::deposit_event(Event::ProofVerificationFailed { 
                        proof_hash, 
                        verifier_key_id 
                    });
                    Err(Error::<T>::VerificationFailed.into())
                }
            }
        }
    }

    impl<T: Config> Pallet<T> {
        /// Check if a proof has been verified
        pub fn is_proof_verified(proof_hash: &T::Hash) -> bool {
            Self::verified_proofs(proof_hash)
        }

        /// Get the number of registered verifier keys
        pub fn verifier_key_count() -> u32 {
            Self::next_verifier_key_id()
        }
    }

    /// Weight functions for the pallet
    pub trait WeightInfo {
        fn register_verifier_key() -> Weight;
        fn verify_proof() -> Weight;
    }

    /// Default weight implementation
    impl WeightInfo for () {
        fn register_verifier_key() -> Weight {
            Weight::from_parts(10_000, 0)
        }

        fn verify_proof() -> Weight {
            // Proof verification is computationally expensive
            Weight::from_parts(1_000_000, 0)
        }
    }
}

// Re-export pallet types when substrate feature is enabled
#[cfg(feature = "substrate")]
pub use pallet::*;
pub use ark_poly_commit::kzg10::KZG10;
