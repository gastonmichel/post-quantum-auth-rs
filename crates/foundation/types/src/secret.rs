//! The `Secret<T>` type (POL-8).

use core::fmt;

use zeroize::Zeroize;

/// A secret value, for example a password or a bearer token.
///
/// This type has these properties (POL-8):
///
/// - It zeroizes its value on drop.
/// - Its `Debug` form is `Secret([REDACTED])`.
/// - It has no `Display`, no `Serialize` and no `PartialEq`. Thus code cannot
///   print it, write it to the wire, or compare it with `==` (QA-7).
/// - It has no `Clone`. Thus only one copy of the value exists.
///
/// To compare two secrets, use the constant-time helper of `pqauth-crypto`.
///
/// ```
/// use pqauth_types::Secret;
///
/// let secret = Secret::new(String::from("pqs_value"));
/// assert_eq!(format!("{secret:?}"), "Secret([REDACTED])");
/// assert_eq!(secret.expose_secret(), "pqs_value");
/// ```
///
/// The compiler refuses `Display`:
///
/// ```compile_fail,E0277
/// use pqauth_types::Secret;
///
/// let secret = Secret::new(String::from("pqs_value"));
/// let _ = format!("{secret}");
/// ```
///
/// The compiler refuses `Serialize`:
///
/// ```compile_fail,E0277
/// use pqauth_types::Secret;
///
/// let secret = Secret::new(String::from("pqs_value"));
/// let _ = serde_json::to_string(&secret);
/// ```
///
/// The compiler refuses `==`:
///
/// ```compile_fail,E0369
/// use pqauth_types::Secret;
///
/// let a = Secret::new(String::from("pqs_value"));
/// let b = Secret::new(String::from("pqs_value"));
/// let _ = a == b;
/// ```
pub struct Secret<T: Zeroize>(T);

impl<T: Zeroize> Secret<T> {
    /// Puts a value in a secret.
    pub fn new(value: T) -> Self {
        Self(value)
    }

    /// Gives a reference to the value.
    ///
    /// Use the value only for the operation that must have it. Do not keep a
    /// copy of it.
    #[must_use]
    pub fn expose_secret(&self) -> &T {
        &self.0
    }
}

impl<T: Zeroize> Drop for Secret<T> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl<T: Zeroize> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::rc::Rc;

    struct Probe(Rc<Cell<bool>>);

    impl Zeroize for Probe {
        fn zeroize(&mut self) {
            self.0.set(true);
        }
    }

    #[test]
    fn pol_8_secret_zeroizes_its_value_on_drop() {
        let zeroized = Rc::new(Cell::new(false));
        let secret = Secret::new(Probe(Rc::clone(&zeroized)));
        assert!(!zeroized.get());
        drop(secret);
        assert!(zeroized.get());
    }

    #[test]
    fn pol_8_secret_debug_is_redacted() {
        let secret = Secret::new(String::from("pqs_do-not-show-this-value"));
        let text = format!("{secret:?} {secret:#?}");
        assert!(!text.contains("pqs_"), "text: {text}");
        assert!(!text.contains("do-not-show"), "text: {text}");
        assert_eq!(format!("{secret:?}"), "Secret([REDACTED])");
    }

    #[test]
    fn pol_8_secret_gives_its_value_only_through_expose_secret() {
        let secret = Secret::new(vec![1_u8, 2, 3]);
        assert_eq!(secret.expose_secret(), &[1_u8, 2, 3]);
    }
}
