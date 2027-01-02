//! The `ssz_static` cases of the consensus-spec tests that Lighthouse's own runner leaves out, for
//! the types a follower decodes from its peers: the partial data columns (Fulu, Gloas) and the lists
//! at and above their limit (`ssz_limit`, Gloas).
//!
//! The signatures in the cases are random bytes, so this runs as Lighthouse's runner does, without
//! decoding them as curve points:
//! `EF_SSZ_STATIC=<dir>/tests cargo test --release --features bls/fake_crypto --test ssz_static --
//! --ignored --nocapture`

use ssz::{Decode, Encode, ProgressiveBitList};
use ssz_types::{ProgressiveVariableList as List, typenum::U0};
use std::{fs, path::Path};
use tree_hash::TreeHash;
use types::*;

/// Above their limit and yet decoded, as these types carry none. What a later check refuses:
/// - aggregation bits: `get_attesting_indices` wants as many bits as the committees have members
///   (the cases `invalid_too_many_aggregation_bits`, `reject_aggregation_bits_size_mismatch`);
/// - transactions: `verify_payload_transaction_count`, by the gas limit (the cases
///   `reject_too_many_transactions*`);
///
/// A state's expected withdrawals are no fault: no peer sends a state, each block's withdrawals replace them.
const TAKEN_BY_THE_DECODER: [&str; 5] = [
    "AggregationBits/ssz_limit/over_limit",
    "Attestation/ssz_limit/aggregation_bits_over_limit",
    "BeaconState/ssz_limit/payload_expected_withdrawals_over_limit",
    "ExecutionPayload/ssz_limit/transactions_over_limit",
    "Transactions/ssz_limit/over_limit",
];

/// The root of a right case, or why a wrong one is refused.
type Decoded = Result<Option<Hash256>, String>;

fn whole<T: Encode>(bytes: &[u8], value: Result<T, ssz::DecodeError>) -> Result<T, String> {
    let value = value.map_err(|err| format!("{err:?}"))?;
    assert_eq!(value.as_ssz_bytes(), bytes, "encoded again");
    Ok(value)
}

fn root<T: Decode + Encode + TreeHash>(bytes: &[u8]) -> Decoded {
    whole(bytes, T::from_ssz_bytes(bytes)).map(|value| Some(value.tree_hash_root()))
}

/// For the types whose root Lighthouse never takes.
fn no_root<T: Decode + Encode>(bytes: &[u8]) -> Decoded {
    whole(bytes, T::from_ssz_bytes(bytes)).map(|_| None)
}

fn decode<E: EthSpec>(fork: &str, name: &str, bytes: &[u8]) -> Decoded {
    match (fork, name) {
        ("fulu", "PartialDataColumnGroupID") => no_root::<Hash256>(bytes),
        ("gloas", "PartialDataColumnGroupID") => no_root::<PartialDataColumnGroupId>(bytes),
        (_, "PartialDataColumnPartsMetadata") => no_root::<PartialDataColumnPartsMetadata<E>>(bytes),
        ("fulu", "PartialDataColumnHeader") => root::<PartialDataColumnHeader<E>>(bytes),
        ("fulu", "PartialDataColumnSidecar") => root::<PartialDataColumnSidecarFulu<E>>(bytes),
        ("gloas", "PartialDataColumnSidecar") => no_root::<PartialDataColumnSidecarGloas<E>>(bytes),
        ("gloas", "AggregationBits") => root::<ProgressiveBitList>(bytes),
        ("gloas", "Attestation") => root::<AttestationGloas<E>>(bytes),
        ("gloas", "Attestations") => root::<List<AttestationGloas<E>, E::MaxAttestationsElectra>>(bytes),
        ("gloas", "AttesterSlashings") => {
            root::<List<AttesterSlashingGloas<E>, E::MaxAttesterSlashingsElectra>>(bytes)
        }
        ("gloas", "AttestingIndices") => root::<List<u64, E::MaxValidatorsPerSlot>>(bytes),
        ("gloas", "BLSToExecutionChanges") => {
            root::<List<SignedBlsToExecutionChange, E::MaxBlsToExecutionChanges>>(bytes)
        }
        ("gloas", "BeaconBlockBody") => root::<BeaconBlockBodyGloas<E>>(bytes),
        ("gloas", "BeaconState") => {
            let spec = ForkName::Gloas.make_genesis_spec(E::default_spec());
            whole(bytes, BeaconState::<E>::from_ssz_bytes(bytes, &spec))
                .map(|mut state| Some(state.update_tree_hash_cache().unwrap()))
        }
        ("gloas", "BlobKZGCommitments") => root::<ProgressiveKzgCommitments<E>>(bytes),
        ("gloas", "BuilderDepositRequests") => {
            root::<List<BuilderDepositRequest, E::MaxBuilderDepositRequestsPerPayload>>(bytes)
        }
        ("gloas", "BuilderExitRequests") => {
            root::<List<BuilderExitRequest, E::MaxBuilderExitRequestsPerPayload>>(bytes)
        }
        ("gloas", "CellsBitList") => no_root::<CellBitmap<E>>(bytes),
        ("gloas", "ConsolidationRequests") => {
            root::<List<ConsolidationRequest, E::MaxConsolidationRequestsPerPayload>>(bytes)
        }
        ("gloas", "DataColumn") => root::<List<Cell<E>, E::MaxBlobCommitmentsPerBlock>>(bytes),
        ("gloas", "DataColumnSidecar") => root::<DataColumnSidecarGloas<E>>(bytes),
        ("gloas", "Deposits") => root::<List<Deposit, U0>>(bytes),
        ("gloas", "ExecutionPayload") => root::<ExecutionPayloadGloas<E>>(bytes),
        ("gloas", "ExecutionPayloadBid") => root::<ExecutionPayloadBid<E>>(bytes),
        ("gloas", "ExecutionRequests") => root::<ExecutionRequestsGloas<E>>(bytes),
        ("gloas", "IndexedAttestation") => root::<IndexedAttestationGloas<E>>(bytes),
        ("gloas", "KZGProofs") => root::<List<KzgProof, E::MaxBlobCommitmentsPerBlock>>(bytes),
        ("gloas", "PayloadAttestations") => {
            root::<List<PayloadAttestation<E>, E::MaxPayloadAttestations>>(bytes)
        }
        ("gloas", "ProposerSlashings") => root::<List<ProposerSlashing, E::MaxProposerSlashings>>(bytes),
        ("gloas", "Transactions") => root::<ProgressiveTransactions>(bytes),
        ("gloas", "VoluntaryExits") => root::<List<SignedVoluntaryExit, E::MaxVoluntaryExits>>(bytes),
        ("gloas", "WithdrawalRequests") => {
            root::<List<WithdrawalRequest, E::MaxWithdrawalRequestsPerPayload>>(bytes)
        }
        ("gloas", "Withdrawals") => root::<ProgressiveWithdrawals<E>>(bytes),
        _ => panic!("no type for {fork} {name}"),
    }
}

/// Runs every left-out case below `dir`; returns how many ran and the lines of the failed ones.
fn run<E: EthSpec>(dir: &Path) -> (usize, Vec<String>) {
    let list = |dir: &Path| {
        let mut names: Vec<_> = fs::read_dir(dir).unwrap().map(|entry| entry.unwrap().path()).collect();
        names.sort();
        names
    };
    let (mut ran, mut failed) = (0, Vec::new());
    for (fork, kind) in ["fulu", "gloas"].into_iter().flat_map(|fork| {
        list(&dir.join(fork).join("ssz_static")).into_iter().map(move |kind| (fork, kind))
    }) {
        let name = kind.file_name().unwrap().to_str().unwrap();
        for suite in list(&kind) {
            if !name.starts_with("PartialDataColumn") && !suite.ends_with("ssz_limit") {
                continue;
            }
            for case in list(&suite) {
                let text = |file| fs::read_to_string(case.join(file)).ok();
                let bytes = fs::read(case.join("serialized.ssz_snappy")).unwrap();
                let bytes = snap::raw::Decoder::new().decompress_vec(&bytes).unwrap();
                let valid = text("meta.yaml").is_none_or(|meta| meta.contains("valid: true"));
                let decoded = decode::<E>(fork, name, &bytes);
                let right = match &decoded {
                    Ok(Some(root)) => valid && text("roots.yaml").unwrap().contains(&format!("{root:?}")),
                    Ok(None) => valid,
                    Err(_) => !valid,
                };
                ran += 1;
                if !right {
                    failed.push(format!("{}: valid {valid}, got {decoded:?}", case.display()));
                }
            }
        }
    }
    (ran, failed)
}

#[test]
#[ignore = "needs the consensus-spec tests, EF_SSZ_STATIC=<dir>/tests"]
fn types_of_peers_decode_as_the_specs_say() {
    let dir = std::env::var("EF_SSZ_STATIC").expect("EF_SSZ_STATIC");
    let (minimal, mut failed) = run::<MinimalEthSpec>(&Path::new(&dir).join("minimal"));
    let (mainnet, more) = run::<MainnetEthSpec>(&Path::new(&dir).join("mainnet"));
    failed.extend(more);
    let (taken, failed): (Vec<_>, Vec<_>) =
        failed.into_iter().partition(|line| TAKEN_BY_THE_DECODER.iter().any(|case| line.contains(case)));
    println!("minimal {minimal}, mainnet {mainnet}, failed {}, taken by the decoder {}", failed.len(), taken.len());
    assert!(minimal > 0 && mainnet > 0, "no cases");
    assert!(failed.is_empty(), "{}", failed.join("\n"));
    assert_eq!(taken.len(), 2 * TAKEN_BY_THE_DECODER.len(), "{}", taken.join("\n"));
}
