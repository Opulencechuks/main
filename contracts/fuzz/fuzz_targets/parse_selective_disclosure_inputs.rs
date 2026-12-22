
#![no_main]

use libfuzzer_sys::fuzz_target;
use soroban_sdk::{Bytes, Env};

use harpocrates_registry::fuzz_parse_selective_disclosure_inputs;

fuzz_target!(|data: &[u8]| {
    let env = Env::default();
    let public_inputs = Bytes::from_slice(&env, data);

    let accepted = fuzz_parse_selective_disclosure_inputs(&env, &public_inputs);

    // The parser accepts exactly 352-byte layouts. Every other length
    // must be rejected without panicking.
    assert_eq!(
        accepted,
        data.len() == 352,
        "unexpected parser result for input length {}",
        data.len()
    );
});
