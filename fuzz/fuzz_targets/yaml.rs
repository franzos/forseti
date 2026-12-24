#![no_main]

use forseti_config::{parse_yaml, to_yaml, yaml_scalar};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|s: &str| {
    if let Ok(v) = parse_yaml(s)
        && let Ok(text) = to_yaml(&v)
    {
        assert_eq!(parse_yaml(&text).ok(), Some(v), "{text}");
    }
    // A quoted scalar must survive a YAML round trip unchanged.
    if !s.is_empty() {
        let doc = format!("k: {}\n", yaml_scalar(s));
        let v = parse_yaml(&doc).expect("a quoted scalar must parse");
        assert_eq!(v.get("k").and_then(|k| k.as_str()), Some(s));
    }
});
