//! Bridge lifecycle, cleanup, reentrancy, thread-isolation, and indicative
//! performance tests for the H0d bellpepper -> arkworks bridge.
//!
//! These tests document **actual observed behaviour**, including limitations.
//! They are evidence only, not a product API contract.

use std::hint::black_box;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use bellpepper_core::ConstraintSystem;
use bellpepper_core::num::AllocatedNum;
use bls12381_hash_poc::{
    ArkBridge, filecoin_poseidon_constants, live_bridge_ids, native_poseidon, scalar_to_fr,
};
use blstrs::Scalar;
use generic_array::typenum::U2;
use neptune::circuit2::poseidon_hash_allocated;
use neptune::poseidon::PoseidonConstants;

fn constants() -> PoseidonConstants<Scalar, U2> {
    filecoin_poseidon_constants()
}

/// Synthesize `Poseidon(left, right)` into a fresh bridge and return the
/// arkworks-assigned output together with the satisfaction flag.
fn synthesize(bridge: &mut ArkBridge, left: Scalar, right: Scalar) -> (ark_bls12_381::Fr, bool) {
    let constants = constants();
    let a = AllocatedNum::alloc(bridge.namespace(|| "left"), || Ok(left)).unwrap();
    let b = AllocatedNum::alloc(bridge.namespace(|| "right"), || Ok(right)).unwrap();
    let out = poseidon_hash_allocated(&mut *bridge, vec![a, b], &constants).unwrap();
    let value = bridge.assigned_value(out.get_variable()).unwrap();
    let satisfied = bridge.ark_cs().is_satisfied().unwrap();
    (value, satisfied)
}

#[test]
fn multiple_live_bridges_in_one_thread_are_isolated() {
    assert!(
        live_bridge_ids().is_empty(),
        "test thread must start with an empty bridge registry"
    );

    let constants = constants();
    let native_a = native_poseidon(&[Scalar::from(1u64), Scalar::from(2u64)], &constants);
    let native_b = native_poseidon(&[Scalar::from(3u64), Scalar::from(4u64)], &constants);

    let mut a = ArkBridge::new();
    let mut b = ArkBridge::new();
    let id_a = a.diagnostic_id();
    let id_b = b.diagnostic_id();
    assert_ne!(id_a, id_b, "bridge ids must be unique");
    assert_eq!(live_bridge_ids(), vec![id_a.min(id_b), id_a.max(id_b)]);

    let (value_a, satisfied_a) = synthesize(&mut a, Scalar::from(1u64), Scalar::from(2u64));
    let (value_b, satisfied_b) = synthesize(&mut b, Scalar::from(3u64), Scalar::from(4u64));

    assert!(satisfied_a && satisfied_b);
    assert_eq!(value_a, scalar_to_fr(&native_a));
    assert_eq!(value_b, scalar_to_fr(&native_b));
    let constraints_a = a.ark_cs().num_constraints();
    assert_eq!(constraints_a, b.ark_cs().num_constraints());
    assert_eq!(
        live_bridge_ids(),
        vec![id_a.min(id_b), id_a.max(id_b)],
        "synthesis must not remove or duplicate registry entries"
    );

    drop(a);
    assert_eq!(live_bridge_ids(), vec![id_b]);
    assert_eq!(
        b.ark_cs().num_constraints(),
        constraints_a,
        "remaining bridge must stay usable after a sibling is dropped"
    );
}

#[test]
fn drop_removes_registry_entry_and_ids_are_not_reused() {
    const ITERATIONS: usize = 32;
    assert!(live_bridge_ids().is_empty());

    let constants = constants();
    let mut observed_ids = Vec::with_capacity(ITERATIONS);

    for _ in 0..ITERATIONS {
        let mut bridge = ArkBridge::new();
        let id = bridge.diagnostic_id();
        assert_eq!(live_bridge_ids(), vec![id]);

        // Exercise the bridge so the entry is not merely an empty placeholder.
        let (value, satisfied) = synthesize(&mut bridge, Scalar::from(1u64), Scalar::from(2u64));
        assert!(satisfied);
        assert_eq!(
            value,
            scalar_to_fr(&native_poseidon(
                &[Scalar::from(1u64), Scalar::from(2u64)],
                &constants
            ))
        );

        drop(bridge);
        assert!(
            live_bridge_ids().is_empty(),
            "drop must remove exactly its own registry entry"
        );
        observed_ids.push(id);
    }

    let mut deduplicated = observed_ids.clone();
    deduplicated.sort_unstable();
    deduplicated.dedup();
    assert_eq!(
        deduplicated.len(),
        ITERATIONS,
        "bridge ids must not be reused after drop"
    );
    assert!(
        observed_ids.windows(2).all(|pair| pair[0] < pair[1]),
        "ids must be monotonically increasing: {observed_ids:?}"
    );
}

#[test]
fn second_bridge_can_be_synthesized_reentrantly_while_first_is_active() {
    assert!(live_bridge_ids().is_empty());
    let constants = constants();
    let native_inner = native_poseidon(&[Scalar::from(5u64), Scalar::from(6u64)], &constants);
    let native_outer = native_poseidon(&[Scalar::from(7u64), Scalar::from(8u64)], &constants);

    let mut outer = ArkBridge::new();
    let outer_id = outer.diagnostic_id();
    let mut inner_id = 0u64;
    let mut inner_checked = false;

    // The value closure runs inside `outer`'s synthesis; it creates, fully
    // synthesizes, verifies and drops a *second* bridge.
    let outer_left = AllocatedNum::alloc(outer.namespace(|| "outer_left"), || {
        let mut inner = ArkBridge::new();
        inner_id = inner.diagnostic_id();
        assert_ne!(inner_id, outer_id);

        let (value, satisfied) = synthesize(&mut inner, Scalar::from(5u64), Scalar::from(6u64));
        assert!(
            satisfied,
            "inner bridge must be satisfied mid-outer-synthesis"
        );
        assert_eq!(value, scalar_to_fr(&native_inner));
        assert_eq!(live_bridge_ids(), {
            let mut ids = vec![outer_id, inner_id];
            ids.sort_unstable();
            ids
        });

        drop(inner);
        assert_eq!(live_bridge_ids(), vec![outer_id]);
        inner_checked = true;
        Ok(Scalar::from(7u64))
    })
    .unwrap();

    let outer_right =
        AllocatedNum::alloc(outer.namespace(|| "outer_right"), || Ok(Scalar::from(8u64))).unwrap();
    let out =
        poseidon_hash_allocated(&mut outer, vec![outer_left, outer_right], &constants).unwrap();

    assert!(inner_checked, "reentrant inner bridge closure did not run");
    assert_ne!(inner_id, outer_id);
    assert!(outer.ark_cs().is_satisfied().unwrap());
    assert_eq!(
        outer.assigned_value(out.get_variable()).unwrap(),
        scalar_to_fr(&native_outer)
    );
    assert_eq!(live_bridge_ids(), vec![outer_id]);
}

#[test]
fn parallel_threads_have_isolated_registries() {
    assert!(live_bridge_ids().is_empty());
    let constants = constants();
    let constants = Arc::new(constants);
    let native = native_poseidon(&[Scalar::from(1u64), Scalar::from(2u64)], &constants);

    // A main-thread bridge must not be visible from worker threads.
    let mut main_bridge = ArkBridge::new();
    let main_id = main_bridge.diagnostic_id();
    assert_eq!(live_bridge_ids(), vec![main_id]);

    const THREADS: usize = 8;
    let mut handles = Vec::with_capacity(THREADS);
    for _ in 0..THREADS {
        let constants = Arc::clone(&constants);
        handles.push(thread::spawn(move || {
            assert!(
                live_bridge_ids().is_empty(),
                "worker thread must not see another thread's registry"
            );
            let ids_before = live_bridge_ids();
            let mut bridge = ArkBridge::new();
            let id = bridge.diagnostic_id();
            assert!(!ids_before.contains(&id));
            assert_eq!(live_bridge_ids(), vec![id]);

            let a = AllocatedNum::alloc(bridge.namespace(|| "left"), || Ok(Scalar::from(1u64)))
                .unwrap();
            let b = AllocatedNum::alloc(bridge.namespace(|| "right"), || Ok(Scalar::from(2u64)))
                .unwrap();
            let out = poseidon_hash_allocated(&mut bridge, vec![a, b], &constants).unwrap();
            let value = bridge.assigned_value(out.get_variable()).unwrap();
            assert!(bridge.ark_cs().is_satisfied().unwrap());
            assert_eq!(live_bridge_ids(), vec![id]);

            drop(bridge);
            assert!(live_bridge_ids().is_empty());
            (id, value)
        }));
    }

    let results: Vec<(u64, ark_bls12_381::Fr)> = handles
        .into_iter()
        .map(|handle| handle.join().expect("worker thread must not panic"))
        .collect();

    let mut ids: Vec<u64> = results.iter().map(|(id, _)| *id).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), THREADS, "ids must be globally unique");
    assert!(!ids.contains(&main_id));
    for (_, value) in &results {
        assert_eq!(*value, scalar_to_fr(&native));
    }

    // The main-thread bridge is untouched and still usable.
    assert_eq!(live_bridge_ids(), vec![main_id]);
    let (value, satisfied) = synthesize(&mut main_bridge, Scalar::from(1u64), Scalar::from(2u64));
    assert!(satisfied);
    assert_eq!(value, scalar_to_fr(&native));
}

#[test]
fn bridge_used_on_foreign_thread_fails_closed_with_panic() {
    let bridge = ArkBridge::new();
    let id = bridge.diagnostic_id();
    assert_eq!(live_bridge_ids(), vec![id]);

    let outcome = thread::spawn(move || {
        // `ark_cs()` must not reach the creating thread's thread-local registry.
        let result = catch_unwind(AssertUnwindSafe(|| bridge.ark_cs()));
        let message = match &result {
            Ok(_) => None,
            Err(payload) => Some(panic_message(payload.as_ref())),
        };
        // The bridge is dropped on the foreign thread; see the separate
        // cross-thread cleanup test for the resulting creator-side entry.
        drop(bridge);
        message
    })
    .join()
    .expect("the panic is caught inside the worker thread");

    let message = outcome.expect("using a bridge on a foreign thread must fail closed");
    assert!(
        message.contains("different thread"),
        "unexpected panic message: {message}"
    );

    // Documented limitation: dropping on the foreign thread removed nothing
    // from the *creating* thread's registry.
    assert_eq!(
        live_bridge_ids(),
        vec![id],
        "cross-thread drop currently leaves a stale entry on the creator thread"
    );
}

#[test]
fn cross_thread_drop_leaves_no_usable_bridge_but_a_stale_entry() {
    let bridge = ArkBridge::new();
    let id = bridge.diagnostic_id();
    assert_eq!(live_bridge_ids(), vec![id]);

    thread::spawn(move || {
        assert!(
            live_bridge_ids().is_empty(),
            "worker thread sees its own (empty) registry"
        );
        drop(bridge);
    })
    .join()
    .unwrap();

    // The creating thread still has the registry entry: the drop ran on a
    // thread whose thread-local map does not contain the id. This is a
    // documented memory-retention finding, not id reuse and not a way to
    // resurrect the bridge (there is no safe handle to it any more).
    assert_eq!(live_bridge_ids(), vec![id]);
}

fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(message) = payload.downcast_ref::<String>() {
        message.clone()
    } else if let Some(message) = payload.downcast_ref::<&str>() {
        (*message).to_string()
    } else {
        "<non-string panic payload>".to_string()
    }
}

fn summarize(samples: &mut [Duration]) -> (f64, f64, f64, f64) {
    samples.sort_unstable();
    let micros = |duration: Duration| duration.as_secs_f64() * 1e6;
    let min = micros(samples[0]);
    let p50 = micros(samples[samples.len() / 2]);
    let p95 = micros(samples[(samples.len() * 95) / 100]);
    let max = micros(samples[samples.len() - 1]);
    // Median of an even-length sample is reported as the upper middle value,
    // which is sufficient for an indicative measurement.
    (min, p50, p95, max)
}

/// Indicative, debug-build timing. Not a performance SLA and not comparable to
/// release-mode or production benchmarks.
#[test]
fn indicative_performance_native_and_bridge_synthesis() {
    const WARMUP: usize = 5;
    const RUNS: usize = 30;

    let constants = constants();
    let left = Scalar::from(1u64);
    let right = Scalar::from(2u64);
    let expected = native_poseidon(&[left, right], &constants);
    let expected_fr = scalar_to_fr(&expected);

    for _ in 0..WARMUP {
        black_box(native_poseidon(&[left, right], &constants));
    }
    let mut native_samples = Vec::with_capacity(RUNS);
    for _ in 0..RUNS {
        let start = Instant::now();
        let output = native_poseidon(&[left, right], &constants);
        native_samples.push(start.elapsed());
        assert_eq!(output, expected);
    }

    for _ in 0..WARMUP {
        let mut bridge = ArkBridge::new();
        black_box(synthesize(&mut bridge, left, right));
    }
    let mut bridge_samples = Vec::with_capacity(RUNS);
    for _ in 0..RUNS {
        let start = Instant::now();
        let mut bridge = ArkBridge::new();
        let a = AllocatedNum::alloc(bridge.namespace(|| "left"), || Ok(left)).unwrap();
        let b = AllocatedNum::alloc(bridge.namespace(|| "right"), || Ok(right)).unwrap();
        let out = poseidon_hash_allocated(&mut bridge, vec![a, b], &constants).unwrap();
        let satisfied = bridge.ark_cs().is_satisfied().unwrap();
        let value = bridge.assigned_value(out.get_variable()).unwrap();
        let elapsed = start.elapsed();
        assert!(satisfied);
        assert_eq!(value, expected_fr);
        bridge_samples.push(elapsed);
    }

    let (n_min, n_p50, n_p95, n_max) = summarize(&mut native_samples);
    let (b_min, b_p50, b_p95, b_max) = summarize(&mut bridge_samples);
    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    eprintln!(
        "indicative native Neptune Poseidon hash ({profile}, {RUNS} runs): min={n_min:.2}us p50={n_p50:.2}us p95={n_p95:.2}us max={n_max:.2}us"
    );
    eprintln!(
        "indicative bellpepper->arkworks Poseidon synthesis incl. bridge create/drop ({profile}, {RUNS} runs): min={b_min:.2}us p50={b_p50:.2}us p95={b_p95:.2}us max={b_max:.2}us"
    );
    assert!(n_p50 > 0.0 && b_p50 > 0.0);
}
