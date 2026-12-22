
# Contracts fuzzing

This directory contains fuzz targets for the Harpocrates Stellar contracts.

## Selective-disclosure input parser

The `parse_selective_disclosure_inputs` target exercises the selective-disclosure
public-input parser directly.

The parser expects an exact 352-byte layout containing eleven fixed-width fields.
Inputs with any other length must be rejected without panicking.

The target checks that:

- Exactly 352-byte inputs are accepted by the parser.
- Inputs with malformed lengths are rejected.
- Unexpected parser panics are reported by libFuzzer.

The initial corpus is located at:

`corpus/parse_selective_disclosure_inputs/`

It contains a valid layout and malformed short, empty, and oversized inputs.

## Running the target

From the `contracts` directory:

```bash
cd fuzz
cargo +nightly fuzz run parse_selective_disclosure_inputs
```

To build all fuzz targets without running them:

```bash
cargo +nightly fuzz build
```

The fuzzing-only registry feature exposes the parser wrapper to this crate.
It does not add a Soroban contract entrypoint or change production verification
behavior.
