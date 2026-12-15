//! The email addresses that pqauth accepts (CRD-1).
//!
//! The `url` crate converts an international domain with the WHATWG URL standard (DEP-2).
//! The rules in this module are stricter than that standard and than RFC 5322. They refuse
//! each text that different programs can read in different ways.

use url::Host;

use crate::CodecError;

/// The maximum length of an address in bytes, after the conversion.
const MAX_ADDRESS: usize = 254;

/// The maximum length of the part before the `@` in bytes.
const MAX_NAME: usize = 64;

/// The maximum length of one part of the domain in bytes.
const MAX_LABEL: usize = 63;

/// Examines an email address, and gives the text that pqauth stores and sends (CRD-1).
///
/// The function first removes ASCII white space at the start and at the end of `text`. These
/// characters are the space, the tab, the line feed, the form feed and the carriage return.
/// Then these rules apply:
///
/// - The name before the `@` has 1 to 64 bytes. It is a dot-atom of RFC 5322 in ASCII.
///   Thus a quoted name, a comma and white space in the address are refused.
/// - An international domain gets its ASCII form (`xn--`). An ASCII domain keeps its text.
/// - Each part of the domain has 1 to 63 letters, digits or hyphens, and a hyphen is not
///   the first or the last character. An `xn--` part must be valid.
/// - An IP address is refused in each form that the `url` crate reads. The crate also reads
///   a domain with a number as its last part as an IP address.
/// - The address has a maximum of 254 bytes after the conversion.
///
/// # Errors
///
/// [`CodecError::MalformedEmail`] if the text does not obey these rules.
pub fn canonical(text: &str) -> Result<String, CodecError> {
    let refused = CodecError::MalformedEmail;
    let (name, domain) = text.trim_ascii().split_once('@').ok_or(refused)?;
    if name.len() > MAX_NAME || !name.split('.').all(is_atom) {
        return Err(refused);
    }
    // `Host::parse` decodes percent escapes. CRD-1 does not permit them.
    if domain.contains('%') {
        return Err(refused);
    }
    // The parser also refuses an `xn--` part that is not valid, and it finds each form of
    // an IP address.
    let Ok(Host::Domain(converted)) = Host::parse(domain) else {
        return Err(refused);
    };
    let domain = if domain.is_ascii() {
        domain
    } else {
        converted.as_str()
    };
    let address = format!("{name}@{domain}");
    if address.len() > MAX_ADDRESS || !domain.split('.').all(is_label) {
        return Err(refused);
    }
    Ok(address)
}

/// Gives `true` for an atom of RFC 5322, section 3.2.3: one or more `atext` characters.
fn is_atom(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
}

/// Gives `true` for a part of a domain: letters, digits and hyphens in ASCII.
fn is_label(text: &str) -> bool {
    (1..=MAX_LABEL).contains(&text.len())
        && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !text.starts_with('-')
        && !text.ends_with('-')
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Examines each address, and compares the result with the expected text. `None` is
    /// an address that pqauth refuses.
    fn assert_table(table: &[(&str, Option<&str>)]) {
        for (text, expected) in table {
            let expected = expected
                .map(str::to_owned)
                .ok_or(CodecError::MalformedEmail);
            assert_eq!(canonical(text), expected, "{text:?}");
            // A second conversion does not change the result.
            if let Ok(once) = expected {
                assert_eq!(canonical(&once), Ok(once.clone()), "{text:?}");
            }
        }
    }

    #[test]
    fn crd_1_an_ascii_address_keeps_its_text() {
        for text in [
            "ada@example.com",
            "Ada@Example.COM",
            "ada.lovelace@mail.example.com",
            "o'brien+tag@example.com",
            "!#$%&'*+-/=?^_`{|}~@example.com",
            "ada@my-example.com",
            "ada@ab--cd.example",
            "ada@1.example",
            "ada@xn--bcher-kva.example",
            "ada@XN--Bcher-KVA.example",
        ] {
            assert_table(&[(text, Some(text))]);
        }
    }

    #[test]
    fn crd_1_the_name_is_an_ascii_dot_atom_of_64_bytes_at_most() {
        let longest = format!("{}@example.com", "a".repeat(64));
        let too_long = format!("{}@example.com", "a".repeat(65));
        assert_table(&[
            (&longest, Some(&longest)),
            (&too_long, None),
            ("\"ada\"@example.com", None),
            ("\"a@b\"@example.com", None),
            ("eve,ada@example.com", None),
            ("ada..b@example.com", None),
            (".ada@example.com", None),
            ("ada.@example.com", None),
            (".@example.com", None),
            ("@example.com", None),
            ("b\u{fc}cher@example.com", None),
            ("ada\u{200b}@example.com", None),
            ("ada lovelace@example.com", None),
            ("ada @example.com", None),
            ("ada\t@example.com", None),
            ("ada\r\n@example.com", None),
            ("ada\u{0}@example.com", None),
            ("Ada <ada@example.com>", None),
            ("ada(comment)@example.com", None),
            ("ada:b;@example.com", None),
            ("ada\\b@example.com", None),
        ]);
    }

    #[test]
    fn crd_1_ascii_white_space_at_the_start_and_at_the_end_is_removed() {
        let ada = Some("ada@example.com");
        let longest = format!("{}@example.com", "a".repeat(64));
        assert_table(&[
            (" ada@example.com", ada),
            ("ada@example.com ", ada),
            ("ada@example.com\n", ada),
            ("\t\n\u{c}\r  ada@example.com \t\n\u{c}\r", ada),
            (
                " ada@b\u{fc}cher.example ",
                Some("ada@xn--bcher-kva.example"),
            ),
            // The length limits apply after the removal.
            (&format!(" {longest}"), Some(&longest)),
            // White space in the address stays refused.
            (" ada lovelace@example.com ", None),
            (" ada @example.com ", None),
            (" ada@ example.com ", None),
            (" ", None),
            (" @ ", None),
        ]);
    }

    #[test]
    fn crd_1_a_different_character_at_an_end_is_not_removed() {
        assert_table(&[
            ("\u{a0}ada@example.com", None),
            ("ada\u{a0}@example.com", None),
            ("\u{200b}ada@example.com", None),
            ("ada\u{200b}@example.com", None),
            ("\u{3000}ada@example.com", None),
            ("ada@example.com\u{a0}", None),
            // A vertical tab and a NUL are not ASCII white space.
            ("\u{b}ada@example.com", None),
            ("ada@example.com\u{b}", None),
            ("ada@example.com\u{0}", None),
        ]);
    }

    #[test]
    fn crd_1_an_international_domain_gets_its_ascii_form() {
        let ascii = Some("ada@xn--bcher-kva.example");
        assert_table(&[
            ("ada@b\u{fc}cher.example", ascii),
            ("ada@B\u{dc}CHER.example", ascii),
            // A `u` with a combining diaeresis.
            ("ada@bu\u{308}cher.example", ascii),
            // An ideographic full stop and a full-width full stop.
            ("ada@b\u{fc}cher\u{3002}example", ascii),
            ("ada@b\u{fc}cher\u{ff0e}example", ascii),
            // Full-width letters.
            ("ada@\u{ff45}xample.com", Some("ada@example.com")),
            // The conversion removes a zero-width space.
            ("ada@exam\u{200b}ple.com", Some("ada@example.com")),
            // The rule for a hyphen applies to the ASCII form, which pqauth stores.
            (
                "ada@-b\u{fc}cher.example",
                Some("ada@xn---bcher-4ya.example"),
            ),
            // The name keeps its letter case.
            ("Ada@B\u{dc}CHER.example", Some("Ada@xn--bcher-kva.example")),
        ]);
    }

    #[test]
    fn crd_1_a_domain_that_is_not_letters_digits_and_hyphens_is_refused() {
        let label = format!("ada@{}.example", "a".repeat(63));
        let long_label = format!("ada@{}.example", "a".repeat(64));
        let long_after_conversion = format!("ada@{}.example", "\u{fc}a".repeat(30));
        assert_table(&[
            (&label, Some(&label)),
            (&long_label, None),
            (&long_after_conversion, None),
            ("", None),
            ("ada", None),
            ("@", None),
            ("ada@", None),
            ("a@b@c", None),
            ("ada@example.com.", None),
            ("ada@b\u{fc}cher.example.", None),
            ("ada@example.com\u{3002}", None),
            ("ada@.example.com", None),
            ("ada@example..com", None),
            ("ada@a.\u{200b}.example", None),
            ("ada@\u{200b}", None),
            ("ada@-a.example", None),
            ("ada@a-.example", None),
            ("ada@a_b.example", None),
            ("ada@a_b\u{fc}.example", None),
            ("ada@exa mple.com", None),
            ("ada@ example.com", None),
            ("ada@\texample.com", None),
            ("ada@ b\u{fc}cher.example", None),
            ("ada@b\u{fc}cher.example\r\nBcc: eve", None),
            ("ada@example.com\u{7f}", None),
            ("ada@example.com,eve.example", None),
            ("ada@example.com:25", None),
            // A percent escape, also a full-width percent character.
            ("ada@ex%61mple.com", None),
            ("ada@b%C3%BCcher.example", None),
            ("ada@b\u{fc}cher%2eexample", None),
            ("ada@ex\u{ff05}61mple.com", None),
            // A zero-width joiner and a direction override.
            ("ada@exam\u{200d}ple.com", None),
            ("ada@exam\u{202e}ple.com", None),
            // An `xn--` part that is not valid: no text, a control character, and
            // the encoding of a capital letter, of a zero-width space and of ASCII text.
            ("ada@xn--.example", None),
            ("ada@xn--a.example", None),
            ("ada@xn--bcher-Kva\u{fc}.example", None),
            ("ada@xn--bcher-2pa.example", None),
            ("ada@xn--example-1z6c.example", None),
            ("ada@xn--example-.example", None),
        ]);
    }

    #[test]
    fn crd_1_an_ip_address_is_refused() {
        for domain in [
            "[127.0.0.1]",
            "[IPv6:::1]",
            "[::1]",
            "::1",
            "1.2.3.4",
            "0x7f.1",
            "0x7f000001",
            "2130706433",
            "0177.0.0.1",
            "1.2.3.4.",
            // Full-width digits, and ideographic full stops.
            "\u{ff11}.2.3.4",
            "1\u{3002}2\u{3002}3\u{3002}4",
            "1.2.3.\u{200b}4",
        ] {
            assert_table(&[(&format!("ada@{domain}"), None)]);
        }
    }

    #[test]
    fn crd_1_a_domain_with_a_number_as_its_last_part_is_refused() {
        assert_table(&[("a@example.123", None), ("a@example.0xff", None)]);
    }

    #[test]
    fn crd_1_the_full_address_has_254_bytes_at_most_after_the_conversion() {
        let labels = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(56),
        ]
        .join(".");
        let longest = format!("ada4@{labels}");
        assert_eq!(longest.len(), 253);
        let longest = format!("a{longest}");
        let too_long = format!("a{longest}");
        // Under the limit before the conversion, and over it after the conversion.
        let grows = format!("ada@{}example", "\u{fc}.".repeat(60));
        assert!(grows.len() <= 254);
        // Over the limit before the conversion, and under it after the conversion.
        let shrinks = format!("ada@{0}.{0}.example", "\u{4e2d}".repeat(50));
        assert!(shrinks.len() > 254);
        assert_table(&[
            (&longest, Some(&longest)),
            (&too_long, None),
            (&grows, None),
        ]);
        let shrunk = canonical(&shrinks).unwrap();
        assert!(shrunk.is_ascii() && shrunk.len() <= 254, "{shrunk}");
    }
}
