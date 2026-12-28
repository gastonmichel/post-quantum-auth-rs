//! The function from the profile JSON of a provider to the fields of an identity (OAC-4).

use serde_json::Value;

/// The longest subject in bytes. `OpenID` Connect has the same limit.
const MAX_SUBJECT: usize = 255;

/// The longest display name in characters.
const MAX_NAME: usize = 200;

/// The fields of an identity that a provider gives (OAC-4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    /// The stable identifier of the person at the provider. Use [`subject`] to read it.
    pub subject: String,
    /// The email address, if the provider gives one.
    pub email: Option<String>,
    /// `true` only if the provider states that the address is verified (OAC-5).
    pub email_verified: bool,
    /// The display name, if the provider gives one.
    pub name: Option<String>,
    /// The URL of a picture, if the provider gives one. pqauth never fetches it.
    pub picture: Option<String>,
}

/// Gives the subject of `value`: a text, or an integer as its decimal digits (OAC-4).
///
/// Gives `None` for a float, for an empty or long text, and for a text with a control
/// character. A float can lose digits. Then two persons could have the same subject.
#[must_use]
pub fn subject(value: &Value) -> Option<String> {
    let text = match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => number
            .as_u64()
            .map(|number| number.to_string())
            .or_else(|| number.as_i64().map(|number| number.to_string()))?,
        _ => return None,
    };
    let valid =
        !text.is_empty() && text.len() <= MAX_SUBJECT && !text.chars().any(char::is_control);
    valid.then_some(text)
}

fn text(value: &Value, name: &str) -> Option<String> {
    value.get(name)?.as_str().map(str::to_owned)
}

/// Gives a short name with no control character.
fn display_name(text: &str) -> Option<String> {
    let clean: String = text.chars().filter(|c| !c.is_control()).collect();
    let short: String = clean.trim().chars().take(MAX_NAME).collect();
    (!short.is_empty()).then_some(short)
}

/// Gives `true` only for the JSON value `true` (OAC-5). A text is not a statement.
fn states(value: &Value, name: &str) -> bool {
    value.get(name) == Some(&Value::Bool(true))
}

/// The mapping of the standard claims of `OpenID` Connect: `sub`, `email`, `email_verified`,
/// `name` and `picture`. It is the default of a generic provider (OAC-4).
#[must_use]
pub fn standard_profile(profile: &Value, _emails: Option<&Value>) -> Option<Profile> {
    let email = text(profile, "email");
    Some(Profile {
        subject: subject(profile.get("sub")?)?,
        email_verified: email.is_some() && states(profile, "email_verified"),
        email,
        name: text(profile, "name").and_then(|name| display_name(&name)),
        picture: text(profile, "picture"),
    })
}

/// The mapping of Microsoft (OAC-13). An address is verified only if the claim `xms_edov` is
/// the JSON value `true`. Microsoft says that the claim `email` can be wrong. Thus the claim
/// `email_verified` has no effect.
pub(crate) fn microsoft_profile(profile: &Value, _emails: Option<&Value>) -> Option<Profile> {
    let email = text(profile, "email");
    Some(Profile {
        subject: subject(profile.get("sub")?)?,
        email_verified: email.is_some() && states(profile, "xms_edov"),
        email,
        name: text(profile, "name").and_then(|name| display_name(&name)),
        picture: text(profile, "picture"),
    })
}

/// The mapping of Apple (OAC-15). Apple states a verified address with `email_verified` as the
/// JSON value `true` or exactly the text `"true"`. Each other value is not a statement. The other
/// fields are the fields of [`standard_profile`].
pub(crate) fn apple_profile(profile: &Value, emails: Option<&Value>) -> Option<Profile> {
    let mut mapped = standard_profile(profile, emails)?;
    let text = profile.get("email_verified").and_then(Value::as_str) == Some("true");
    mapped.email_verified |= mapped.email.is_some() && text;
    Some(mapped)
}

/// The longest field `user` of Apple in bytes (OAC-15).
const MAX_APPLE_USER: usize = 1024;

/// Gives the name of the field `user` of the form of Apple (OAC-15): the first name and the last
/// name, with one space, and the rules of a display name.
///
/// The field has no signature, and it comes through the browser. Thus the function reads no
/// other member, also not the address. It gives `None` for a long text, for a text that is not
/// one JSON object, for a member of a different type and for an empty name.
pub(crate) fn apple_name(user: &str) -> Option<String> {
    if user.len() > MAX_APPLE_USER {
        return None;
    }
    let user = pqauth_jose::parse_object(user.as_bytes()).ok()?;
    let name = user.get("name")?.as_object()?;
    let mut parts = Vec::new();
    for member in ["firstName", "lastName"] {
        match name.get(member) {
            None => {}
            Some(Value::String(part)) => parts.extend(display_name(part)),
            Some(_) => return None,
        }
    }
    display_name(&parts.join(" "))
}

/// The mapping of GitHub. Only the emails endpoint gives the address, because the address
/// of the profile is a public text and has no verified state (OAC-4).
pub(crate) fn github_profile(user: &Value, emails: Option<&Value>) -> Option<Profile> {
    let primary = emails
        .and_then(Value::as_array)
        .and_then(|list| list.iter().find(|entry| states(entry, "primary")));
    let email = primary.and_then(|entry| text(entry, "email"));
    Some(Profile {
        subject: subject(user.get("id")?)?,
        email_verified: email.is_some() && primary.is_some_and(|entry| states(entry, "verified")),
        email,
        name: text(user, "name")
            .and_then(|name| display_name(&name))
            .or_else(|| text(user, "login").and_then(|login| display_name(&login))),
        picture: text(user, "avatar_url"),
    })
}

/// The mapping of Discord (OAC-4).
pub(crate) fn discord_profile(user: &Value, _emails: Option<&Value>) -> Option<Profile> {
    let subject = subject(user.get("id")?)?;
    let email = text(user, "email");
    let picture = text(user, "avatar")
        .map(|avatar| format!("https://cdn.discordapp.com/avatars/{subject}/{avatar}.png"));
    Some(Profile {
        email_verified: email.is_some() && states(user, "verified"),
        email,
        name: text(user, "global_name")
            .and_then(|name| display_name(&name))
            .or_else(|| text(user, "username").and_then(|name| display_name(&name))),
        picture,
        subject,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn github(user: &Value, emails: &Value) -> Profile {
        github_profile(user, Some(emails)).unwrap()
    }

    #[test]
    fn oac_4_the_subject_is_a_text_or_an_integer_and_never_a_float() {
        assert_eq!(
            subject(&json!("80351110224678912")),
            Some("80351110224678912".into())
        );
        assert_eq!(subject(&json!(583_231)), Some("583231".into()));
        // A number above 2^53 keeps each digit.
        let large: Value = serde_json::from_str("18446744073709551615").unwrap();
        assert_eq!(subject(&large), Some("18446744073709551615".into()));
        assert_eq!(subject(&json!("x".repeat(255))), Some("x".repeat(255)));
        for refused in [
            "1.0",
            "1e3",
            "\"\"",
            "null",
            "true",
            "[1]",
            "{}",
            "18446744073709551616",
        ] {
            let value: Value = serde_json::from_str(refused).unwrap();
            assert_eq!(subject(&value), None, "{refused}");
        }
        assert_eq!(subject(&json!("x".repeat(256))), None);
        assert_eq!(subject(&json!("a\nb")), None);
    }

    #[test]
    fn oac_5_only_the_json_value_true_means_that_the_address_is_verified() {
        let verified = |value: Value| {
            let profile = json!({ "sub": "1", "email": "a@example.com", "email_verified": value });
            standard_profile(&profile, None).unwrap().email_verified
        };
        assert!(verified(json!(true)));
        for value in [
            json!("true"),
            json!(1),
            json!("yes"),
            json!(null),
            json!(false),
        ] {
            assert!(!verified(value.clone()), "{value}");
        }
        let absent = json!({ "sub": "1", "email": "a@example.com" });
        assert!(!standard_profile(&absent, None).unwrap().email_verified);
        let no_address = json!({ "sub": "1", "email_verified": true });
        assert!(!standard_profile(&no_address, None).unwrap().email_verified);
    }

    #[test]
    fn oac_4_the_standard_profile_has_the_fields_of_openid_connect() {
        let profile = json!({
            "sub": "abc", "email": "a@example.com", "email_verified": true,
            "name": "Ada", "picture": "https://idp.example/a.png",
        });
        let expected = Profile {
            subject: "abc".into(),
            email: Some("a@example.com".into()),
            email_verified: true,
            name: Some("Ada".into()),
            picture: Some("https://idp.example/a.png".into()),
        };
        assert_eq!(standard_profile(&profile, None), Some(expected));
        assert_eq!(
            standard_profile(&json!({ "email": "a@example.com" }), None),
            None
        );
    }

    #[test]
    fn oac_15_apple_states_a_verified_address_with_true_or_the_text_true() {
        let verified = |value: Option<Value>| {
            let mut profile = json!({ "sub": "1", "email": "a@privaterelay.appleid.com" });
            if let Some(value) = value {
                profile["email_verified"] = value;
            }
            apple_profile(&profile, None).unwrap().email_verified
        };
        assert!(verified(Some(json!(true))));
        assert!(verified(Some(json!("true"))));
        for value in [
            json!("TRUE"),
            json!("True"),
            json!(" true"),
            json!("yes"),
            json!(1),
            json!("1"),
            json!(false),
            json!("false"),
            json!(null),
            json!(["true"]),
        ] {
            assert!(!verified(Some(value.clone())), "{value}");
        }
        assert!(!verified(None));
        let no_address = json!({ "sub": "1", "email_verified": "true" });
        assert!(!apple_profile(&no_address, None).unwrap().email_verified);
        // The rule is only for the mapping of Apple.
        let text = json!({ "sub": "1", "email": "a@example.com", "email_verified": "true" });
        assert!(!standard_profile(&text, None).unwrap().email_verified);
        let profile = apple_profile(&text, None).unwrap();
        assert_eq!(profile.subject, "1");
        assert_eq!(profile.email.as_deref(), Some("a@example.com"));
    }

    #[test]
    fn oac_4_github_gives_the_verified_primary_address_of_the_emails_endpoint() {
        let user = json!({
            "id": 583_231, "login": "octocat", "name": "The Octocat",
            "email": "public@example.com", "avatar_url": "https://avatars.example/1",
        });
        let emails = json!([
            { "email": "other@example.com", "primary": false, "verified": true },
            { "email": "primary@example.com", "primary": true, "verified": true },
        ]);
        let expected = Profile {
            subject: "583231".into(),
            email: Some("primary@example.com".into()),
            email_verified: true,
            name: Some("The Octocat".into()),
            picture: Some("https://avatars.example/1".into()),
        };
        assert_eq!(github(&user, &emails), expected);
        // A primary address that is not verified stays not verified.
        let emails = json!([{ "email": "p@example.com", "primary": true, "verified": false }]);
        let profile = github(&user, &emails);
        assert_eq!(profile.email.as_deref(), Some("p@example.com"));
        assert!(!profile.email_verified);
        // The public address of the profile is never the address of the identity.
        for emails in [
            json!([]),
            json!({ "message": "x" }),
            json!([{ "email": "a@b.c" }]),
        ] {
            assert_eq!(github(&user, &emails).email, None);
        }
        assert_eq!(github_profile(&user, None).unwrap().email, None);
    }

    #[test]
    fn oac_4_github_gives_the_login_for_a_user_with_no_name() {
        let user = json!({ "id": 1, "login": "octocat", "name": null });
        assert_eq!(
            github_profile(&user, None).unwrap().name.as_deref(),
            Some("octocat")
        );
        assert_eq!(github_profile(&json!({ "login": "octocat" }), None), None);
    }

    #[test]
    fn oac_4_discord_gives_the_identifier_the_address_and_the_display_name() {
        let user = json!({
            "id": "80351110224678912", "username": "nelly", "global_name": "Nelly",
            "email": "nelly@example.com", "verified": true, "avatar": "8342729096ea3675442027381ff50dfe",
        });
        let expected = Profile {
            subject: "80351110224678912".into(),
            email: Some("nelly@example.com".into()),
            email_verified: true,
            name: Some("Nelly".into()),
            picture: Some("https://cdn.discordapp.com/avatars/80351110224678912/8342729096ea3675442027381ff50dfe.png".into()),
        };
        assert_eq!(discord_profile(&user, None), Some(expected));
        let user = json!({ "id": "1", "username": "nelly", "global_name": null, "verified": "true", "email": "n@example.com" });
        let profile = discord_profile(&user, None).unwrap();
        assert_eq!(profile.name.as_deref(), Some("nelly"));
        assert!(!profile.email_verified);
        assert_eq!(profile.picture, None);
    }

    #[test]
    fn oac_4_a_name_is_short_and_has_no_control_character() {
        let name = |text: &str| {
            let profile = json!({ "sub": "1", "name": text });
            standard_profile(&profile, None).unwrap().name
        };
        assert_eq!(
            name(" Ada \u{0}Lovelace\n").as_deref(),
            Some("Ada Lovelace")
        );
        assert_eq!(name("  \u{7}"), None);
        assert_eq!(name(&"é".repeat(300)), Some("é".repeat(200)));
    }
}
