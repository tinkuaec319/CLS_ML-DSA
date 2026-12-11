# Artifact: certificateless signatures from unmodified ML-DSA

This is a reference implementation of the IBS (Fig. 1) and the CLS (Fig. 3) from the paper. It uses the FIPS 204 context interface of liboqs, and it runs all correctness and attack tests and the benchmarks.

## Files
- `mldsa_cls.c`: the implementation, tests and benchmark harness.
- `build.sh`: fetches and builds liboqs (ML-DSA only), compiles the harness and runs it. Usage: `./build.sh [iterations]`.
- `aggregate.py`: computes medians across repeated runs (`python3 aggregate.py runs.csv`).
- `runs.csv`: raw data behind Tables 2 and 3 (5 runs x 2000 iterations).
- `aggregate.txt`, `pooled.txt`: the aggregated output.
- `results_n5000.txt`: one full log, including the test summary.

## Requirements
C11 compiler, CMake, Ninja, git. Tested with GCC 13.3 and liboqs 0.18.0-dev (commit c6afe36).

## What the tests check (20 checks x 3 parameter sets x 2 upk encodings = 120)
- Correctness of the IBS and the CLS, including the cached-upk path.
- Rejection of a wrong identity, a wrong epoch and a wrong message.
- Rejection of cross-identity replay and a certificate/key swap.
- Rejection of a stale or foreign proof of possession.
- Rejection of key replacement that reuses a stale `sigma_ppk`.
- An adversary that holds `x` but not `sk_p` cannot sign.
- Rejection of a re-randomised `sigma_p` and of a mix-and-match `sigma_u`.
- The Type II attack on signature-carried keys (Prop. 5.1): the legacy verifier accepts and the registered-upk verifier rejects.
- The resulting two `upk`s form valid accountability evidence (Prop. 6.5).

This is research code: it does not zeroize secrets.
