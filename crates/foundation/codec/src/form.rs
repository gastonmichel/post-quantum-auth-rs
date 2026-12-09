//! Strict form bodies (`application/x-www-form-urlencoded`).

use crate::CodecError;

/// The fields of a form body, in the sequence of the body.
///
/// Each name occurs one time only.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Form {
    fields: Vec<(String, String)>,
}

impl Form {
    /// Parses a form body.
    ///
    /// These rules are stricter than the WHATWG URL standard:
    ///
    /// - The body must be UTF-8, and the decoded names and values must be UTF-8.
    /// - Each field must have the form `name=value`. An empty field (`a=1&&b=2`) is an error.
    /// - A name must not be empty.
    /// - A name must not occur two times. Different parsers select different values for a duplicate name.
    /// - Each `%` must have two hexadecimal digits after it.
    ///
    /// An empty body gives an empty form.
    ///
    /// # Errors
    ///
    /// The [`CodecError`] that tells which rule the body does not obey.
    pub fn parse(body: &[u8]) -> Result<Self, CodecError> {
        let body = core::str::from_utf8(body).map_err(|_| CodecError::InvalidUtf8)?;
        let mut form = Self::default();
        if body.is_empty() {
            return Ok(form);
        }
        let mut names = std::collections::BTreeSet::new();
        for field in body.split('&') {
            let (name, value) = field.split_once('=').ok_or(CodecError::MalformedForm)?;
            let name = decode_component(name)?;
            if name.is_empty() {
                return Err(CodecError::MalformedForm);
            }
            if !names.insert(name.clone()) {
                return Err(CodecError::DuplicateFormField);
            }
            let value = decode_component(value)?;
            form.fields.push((name, value));
        }
        Ok(form)
    }

    /// Returns the value of the field `name`, if the form has this field.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(field, _)| field == name)
            .map(|(_, value)| value.as_str())
    }

    /// Returns all the fields, in the sequence of the body.
    #[must_use]
    pub fn fields(&self) -> &[(String, String)] {
        &self.fields
    }
}

/// Encodes `fields` as a form body.
///
/// [`Form::parse`] gives the same fields again if the names are not empty and are all different.
pub fn encode_form<'a>(fields: impl IntoIterator<Item = (&'a str, &'a str)>) -> String {
    form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields)
        .finish()
}

/// Decodes one name or one value of a form body. A `+` is a space.
fn decode_component(text: &str) -> Result<String, CodecError> {
    crate::percent::percent_decode(&text.replace('+', " "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dep_2_form_parse_decodes_the_fields_in_sequence() {
        let form = Form::parse(b"email=a%40example.com&password=one+two%2B").unwrap();
        assert_eq!(form.get("email"), Some("a@example.com"));
        assert_eq!(form.get("password"), Some("one two+"));
        assert_eq!(form.get("other"), None);
        assert_eq!(form.fields().len(), 2);
        assert_eq!(form.fields()[0].0, "email");
    }

    #[test]
    fn dep_2_form_parse_accepts_an_empty_body_and_an_empty_value() {
        assert_eq!(Form::parse(b"").unwrap().fields().len(), 0);
        assert_eq!(Form::parse(b"a=").unwrap().get("a"), Some(""));
    }

    #[test]
    fn dep_2_form_parse_refuses_an_ambiguous_field() {
        for body in [
            "a", "a=1&", "&a=1", "a=1&&b=2", "=1", "a=1&=2", "%=1", "a=%zz",
        ] {
            assert!(Form::parse(body.as_bytes()).is_err(), "{body}");
        }
    }

    #[test]
    fn dep_2_form_parse_refuses_a_duplicate_name() {
        assert_eq!(Form::parse(b"a=1&a=2"), Err(CodecError::DuplicateFormField));
        assert_eq!(
            Form::parse(b"a=1&%61=2"),
            Err(CodecError::DuplicateFormField)
        );
    }

    #[test]
    fn dep_2_form_parse_refuses_bytes_that_are_not_utf8() {
        assert_eq!(Form::parse(b"a=\xff"), Err(CodecError::InvalidUtf8));
        assert_eq!(Form::parse(b"a=%ff"), Err(CodecError::InvalidUtf8));
    }

    #[test]
    fn dep_2_encode_form_and_parse_give_the_same_fields() {
        let fields = [("redirect_to", "/a b?c=d&e"), ("name", "\u{e9}+%")];
        let body = encode_form(fields);
        let form = Form::parse(body.as_bytes()).unwrap();
        assert_eq!(form.get("redirect_to"), Some("/a b?c=d&e"));
        assert_eq!(form.get("name"), Some("\u{e9}+%"));
    }
}
