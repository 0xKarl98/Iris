use std::marker::PhantomData;

use ark_ec::{CurveGroup, ScalarMul, VariableBaseMSM};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_std::rand::SeedableRng;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha2::{Digest as ShaDigest, Sha256};

use crate::nova::commitment::{CommitmentScheme, Len};

// Borrowed code from Nexus

pub(crate) const LOG_TARGET: &str = "nexus-nova";

#[derive(Clone, Debug)]
pub struct PedersenCommitment<G>(PhantomData<G>);

impl<T> Len for Vec<T> {
    fn len(&self) -> usize {
        Vec::len(self)
    }
}

impl<G> CommitmentScheme<G> for PedersenCommitment<G>
where
    G: CurveGroup,
    G::MulBase: CanonicalSerialize + CanonicalDeserialize,
{
    type PP = Vec<G::MulBase>;
    type SetupAux = ();

    type Commitment = G;

    fn setup(n: usize, label: &[u8], _aux: &Self::SetupAux) -> Self::PP {
        let _span = tracing::debug_span!(
            target: LOG_TARGET,
            "pedersen::setup",
            ?n,
        )
            .entered();

        // from a16z/jolt
        //
        // https://github.com/a16z/jolt/blob/a665343662c7082c33be4766298324db798cfaa9/jolt-core/src/poly/pedersen.rs#L18-L36
        let mut shake = sha3::Shake256::default();
        shake.update(label);
        let mut buf = vec![];
        G::generator().serialize_compressed(&mut buf).unwrap();
        shake.update(&buf);

        let mut reader = shake.finalize_xof();
        let mut seed = [0u8; 32];
        reader.read(&mut seed);
        let mut rng = rand_chacha::ChaCha20Rng::from_seed(seed);

        let mut gens = Vec::with_capacity(n);
        for _ in 0..n {
            gens.push(G::rand(&mut rng));
        }
        ScalarMul::batch_convert_to_mul_base(&gens)
    }

    fn commit(bases: &Self::PP, scalars: &[G::ScalarField]) -> G {
        let _span = tracing::debug_span!(
            target: LOG_TARGET,
            "pedersen::commit",
            msm_size = scalars.len(),
        )
            .entered();

        assert!(
            bases.len() >= scalars.len(),
            "pedersen::commit called with too many scalars for the number of generators (scalars: {}, bases: {})",
            scalars.len(),
            bases.len()
        );

        VariableBaseMSM::msm_unchecked(&bases[..scalars.len()], scalars)
    }
}

/// Compute a hash of the public parameters for out-of-band verification.
pub fn pedersen_pp_digest<G>(pp: &[G::MulBase]) -> [u8; 32]
where
    G: CurveGroup,
    G::MulBase: CanonicalSerialize,
{
    let mut h = Sha256::new();
    for base in pp {
        let mut buf = vec![];
        base.serialize_compressed(&mut buf).expect("serialize base");
        ShaDigest::update(&mut h, &buf);
    }
    h.finalize().into()
}
