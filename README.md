# Iris

A fork of [server-aided-snarks](https://github.com/h-hafezi/server-aided-snarks), focused on server-aided SNARK/Nova with EMSM/LPN-masked outsourced MSM.

## What changed
- Renamed the crate to `iris`, added `std`/`r1cs` features, removed invalid no_std use.
- Hardened Pedersen/EMSM: allow longer generator lists by taking a prefix, keep original error wording, added domain-separated labels for EMSM Pedersen, and a public-parameter digest for Nova Pedersen.
- Sampling and input checks: sparse noise generation has bounds checks; sparse/dense commitments use strict bounds checks.
- Server-side result checking: added `verify_server_msm` for spot-checking masked MSM returned by the server.
- Test parameters: public parameters sized by constraint/variable upper bounds to avoid undersized cross-term vectors.

## Outsourced computation flow
- Masking: the client samples sparse LPN noise, masks the witness `w` to `w + noise`, and sends only the masked vector.
- Server compute: the server computes MSM on the masked vector and returns the commitment.
- Unmasking: the client holds the noise commitment (from preprocessed public parameters), subtracts it from the server result to recover the real MSM, then continues with standard SNARK/Nova steps.
- Privacy: the server only sees `w + noise`; the noise structure prevents learning the underlying witness.
- Correctness: assumes an honest server by default; use `verify_server_msm` for local spot-checks or wrap the server output in an outer proof/consistency check to prevent forgery.
