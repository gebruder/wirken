//! When two findings name the same defect: their classes are names of one
//! kind of defect, and their places are in one function.

use std::path::Path;

use serde_json::Value;

/// Walks name a class in their own words. Each row is one kind of defect
/// under the names in use for it; a name in no row is a kind of its own.
const KINDS: &[&[&str]] = &[
    &[
        "auth",
        "authz",
        "authorization",
        "authentication",
        "auth_bypass",
        "authentication_bypass",
        "authorization_bypass",
        "access_control",
        "broken_access_control",
        "improper_access_control",
        "missing_access_control",
        "missing_access_check",
        "missing_authorization",
        "missing_authentication",
        "improper_authorization",
        "incorrect_authorization",
        "idor",
    ],
    &["null_dereference", "null_pointer_dereference", "null_deref"],
    &[
        "buffer_overflow",
        "stack_overflow",
        "heap_overflow",
        "stack_buffer_overflow",
        "heap_buffer_overflow",
        "out_of_bounds",
        "out_of_bounds_read",
        "out_of_bounds_write",
        "buffer_overread",
        "buffer_over_read",
        "missing_bounds_check",
    ],
    &["use_after_free", "dangling_reference", "double_free"],
    &["memory_leak", "resource_leak"],
    &[
        "dos",
        "denial_of_service",
        "availability",
        "resource_exhaustion",
        "unbounded_alloc",
        "unbounded_allocation",
    ],
    &[
        "info_disclosure",
        "information_disclosure",
        "info_leak",
        "information_leak",
        "sensitive_data_exposure",
        "secret_exposure",
        "credential_exposure",
    ],
    &[
        "secret_storage",
        "cleartext_credential_storage",
        "plaintext_storage",
    ],
    &["injection", "sql_injection"],
    &[
        "error_handling",
        "improper_error_handling",
        "unchecked_return",
        "unchecked_return_value",
    ],
    &["logic", "logic_error", "business_logic"],
    &["integrity", "data_integrity", "data_loss"],
    &[
        "input_validation",
        "missing_input_validation",
        "improper_input_validation",
    ],
    &[
        "crypto_correctness",
        "crypto_implementation_error",
        "incorrect_crypto_output",
        "incorrect_output",
    ],
    &[
        "side_channel",
        "timing_side_channel",
        "constant_time_violation",
    ],
    &[
        "certificate_validation",
        "improper_certificate_validation",
        "tls_verification_bypass",
    ],
    &["weak_randomness", "rng_misuse"],
    &["race_condition", "toctou"],
    &[
        "integer_overflow",
        "integer_underflow",
        "integer_truncation",
        "narrowing",
    ],
];

/// The first name of the row `class` is in, else `class`.
pub fn kind(class: &str) -> &str {
    KINDS
        .iter()
        .find(|row| row.contains(&class))
        .and_then(|row| row.first())
        .copied()
        .unwrap_or(class)
}

/// The kind of defect a finding names: by the first of its `framing`, else
/// by the class in its id.
pub fn finding_kind(f: &Value) -> &str {
    let named = f.pointer("/framing/0").and_then(Value::as_str);
    let in_id = || {
        let id = f.get("stable_id").and_then(Value::as_str)?;
        id.split_once("::").map(|(class, _)| class)
    };
    kind(named.or_else(in_id).unwrap_or_default())
}

/// Whether two places are the same line, or lines of one function. Lines
/// outside every function are apart.
pub fn same_function(target: &Path, a: (&str, u64), b: (&str, u64)) -> bool {
    if a.0 != b.0 {
        return false;
    }
    if a.1 == b.1 {
        return true;
    }
    let Ok(bytes) = std::fs::read(target.join(a.0)) else {
        return false;
    };
    let functions = super::lyrik_impact::functions(a.0, &String::from_utf8_lossy(&bytes));
    let around = |line: u64| {
        functions
            .iter()
            .filter(|(s, e)| (*s as u64..=*e as u64).contains(&line))
            .min_by_key(|(s, e)| e - s)
    };
    around(a.1).is_some_and(|f| around(b.1) == Some(f))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn names_of_one_kind_agree_and_others_do_not() {
        assert_eq!(kind("null_pointer_dereference"), kind("null_dereference"));
        assert_eq!(kind("idor"), kind("missing_authorization"));
        assert_ne!(kind("null_dereference"), kind("auth"));
        assert_ne!(kind("xss"), kind("injection"));
        assert_eq!(kind("a_new_name"), "a_new_name");
    }

    #[test]
    fn a_name_is_in_one_row() {
        let mut names: Vec<&str> = KINDS.iter().flat_map(|r| r.iter().copied()).collect();
        let n = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), n);
    }

    #[test]
    fn a_finding_is_of_its_first_framing_or_the_class_in_its_id() {
        let f = json!({"framing": ["idor", "xss"], "stable_id": "xss::a.js:1"});
        assert_eq!(finding_kind(&f), "auth");
        assert_eq!(finding_kind(&json!({"stable_id": "xss::a.js:1"})), "xss");
    }

    #[test]
    fn places_are_one_only_inside_one_function() {
        let dir = tempfile::tempdir().unwrap();
        let text = "struct s {\n\tint a;\n\tint b;\n};\nint f(void)\n{\n\treturn 1;\n}\nint g(void)\n{\n\treturn 2;\n}\n";
        std::fs::write(dir.path().join("a.c"), text).unwrap();
        let same = |a, b| same_function(dir.path(), ("a.c", a), ("a.c", b));
        assert!(same(6, 7));
        assert!(!same(7, 11));
        assert!(!same(2, 3));
        assert!(same(2, 2));
        assert!(!same_function(dir.path(), ("a.c", 7), ("b.c", 7)));
    }
}
