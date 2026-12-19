//! The errors of the proto validation Envoy runs on configurations, which HCM v2 words as Envoy's
//! generated validators do.

/// Whether `e` is the cause a message's validation gives, which the message that holds it wraps as
/// an embedded message that failed validation: a field's (`XValidationError.Field: ...`), or that
/// of a oneof that must be set (`field: "name", reason: is required`).
pub(crate) fn is_cause(e: &str) -> bool {
  e.contains("ValidationError.") || e.contains(", reason: is required")
}

#[cfg(test)]
mod tests {
  use super::is_cause;

  #[test]
  fn tells_causes_from_other_errors() {
    assert!(is_cause(
      "FaultAbortValidationError.Percentage: value is required"
    ));
    assert!(is_cause("field: \"error_type\", reason: is required"));
    assert!(!is_cause("unknown cluster: x"));
  }
}
