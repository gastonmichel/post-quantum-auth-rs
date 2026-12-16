//! The secret of a run (QA-16). On the real service, the Worker has a public URL during the run.

/// The header of a request that has the secret.
pub const HEADER: &str = "x-pqauth-test-secret";

/// The binding that has the secret.
pub const BINDING: &str = "TEST_SECRET";

/// Tells if a request with the header value `given` can run a test. A Worker that has no secret
/// refuses each request.
#[must_use]
pub fn permitted(secret: Option<&str>, given: Option<&str>) -> bool {
    secret.is_some_and(|secret| !secret.is_empty() && given == Some(secret))
}

#[cfg(test)]
mod tests {
    use super::permitted;

    #[test]
    fn qa_16_only_the_secret_of_the_run_permits_a_request() {
        assert!(permitted(Some("secret"), Some("secret")));
        assert!(!permitted(Some("secret"), Some("other")));
        assert!(!permitted(Some("secret"), None));
    }

    #[test]
    fn qa_16_a_worker_with_no_secret_refuses_each_request() {
        assert!(!permitted(None, None));
        assert!(!permitted(None, Some("")));
        assert!(!permitted(Some(""), Some("")));
    }
}
