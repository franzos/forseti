#![no_main]

use libfuzzer_sys::fuzz_target;

/// A contained panic leaks jrsonnet's garbage-collected state, which LeakSanitizer would report.
#[unsafe(no_mangle)]
pub extern "C" fn __lsan_is_turned_off() -> i32 {
    1
}

fuzz_target!(
    // libfuzzer-sys aborts in its panic hook, but `check` contains a panic on its own thread.
    init: std::panic::set_hook(Box::new(|_| {})),
    |source: &str| forseti::fuzz_api::hook_body(source)
);
