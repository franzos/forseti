#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|source: &str| forseti::fuzz_api::hook_body(source));
