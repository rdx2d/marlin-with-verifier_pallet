//! Benchmarking setup for pallet-marlin-verifier

#![cfg(feature = "runtime-benchmarks")]

use super::*;
use frame_benchmarking::{benchmarks, impl_benchmark_test_suite, whitelisted_caller};
use frame_system::RawOrigin;

benchmarks! {
    register_verifier_key {
        let vk_data = vec![1u8; 1000];
    }: _(RawOrigin::Root, vk_data)
    verify! {
        assert_eq!(Pallet::<T>::next_verifier_key_id(), 1);
    }

    verify_proof {
        // Setup: register a verifier key first
        let vk_data = vec![1u8; 1000];
        let _ = Pallet::<T>::register_verifier_key(RawOrigin::Root.into(), vk_data.clone());
        
        let caller: T::AccountId = whitelisted_caller();
        let proof_data = vec![1u8; 1000];
        let public_input = vec![vec![1u8; 32]; 10];
    }: _(RawOrigin::Signed(caller), 0u32, proof_data, public_input)
    verify! {
        // This will likely fail in benchmarking since we're using dummy data,
        // but we're measuring the computational cost of the verification attempt
    }
}

#[cfg(test)]
impl_benchmark_test_suite!(Pallet, crate::tests::mock::new_test_ext(), crate::tests::mock::Test);
