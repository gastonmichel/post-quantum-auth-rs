//! The commands and the parser of the arguments (PLT-3).

use core::fmt;
use std::ffi::OsString;

use pqauth_core::users::parse_email;

/// The prefix of each auth command (PLT-3).
const PREFIX: &str = "auth";

/// An auth command (PLT-3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Command {
    /// `auth migrate`: apply the migrations. `auth migrate --plan`: print all the
    /// statements that `auth migrate` runs for the migrations that the database did not
    /// get, and apply nothing (PLT-3, STO-7).
    Migrate {
        /// `true` for `--plan`.
        plan: bool,
    },
    /// `auth keys generate-root`: print a new root key (CRY-3). This command does not
    /// use the `Auth` value. Run it with [`generate_root_key`](crate::generate_root_key).
    GenerateRootKey,
    /// `auth keys list`: print the versions of the root key ring (CRY-3). With the tokens
    /// feature, also print each signing key and the size of a sample access token (TOK-2,
    /// TOK-5).
    ListKeys,
    /// `auth keys status`: print the count of rows that use each root key version (CRY-3).
    KeyStatus,
    /// `auth keys add --kms <identifier>`: register a key of the external signer, and start a
    /// rotation to it (CRY-13).
    AddSigningKey(ExternalKeyName),
    /// `auth keys rotate`: start a rotation of the signing key (TOK-2).
    RotateSigningKey,
    /// `auth keys revoke <kid>`: revoke a signing key in an emergency (TOK-2).
    RevokeSigningKey(KeyId),
    /// `auth admin create <email>`: give the role `admin` to the account with this address
    /// (ADM-4). If no account has the address, create one and send the link to set a password.
    CreateAdministrator(AccountEmail),
    /// `auth oauth apple-secret`: read the client secret of Apple from the standard input, and
    /// print its end time and the number of days that remain (OAC-15). The command fails if
    /// fewer than 30 days remain. Run it with [`run_with`](crate::run_with), or with
    /// [`check_apple_secret`](crate::check_apple_secret).
    CheckAppleSecret,
}

/// The maximum length of an address (CRD-1).
const EMAIL_LENGTH: usize = 254;

/// The email address of an account, in the form that pqauth stores (CRD-1).
///
/// The `Debug` form does not show the text.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AccountEmail {
    bytes: [u8; EMAIL_LENGTH],
    length: u8,
}

impl AccountEmail {
    /// Reads an address. Gives `None` for a text that CRD-1 does not permit.
    fn from_text(text: &str) -> Option<Self> {
        let email = parse_email(text).ok()?;
        let text = email.as_str().as_bytes();
        let mut bytes = [0; EMAIL_LENGTH];
        bytes.get_mut(..text.len())?.copy_from_slice(text);
        let length = u8::try_from(text.len()).ok()?;
        Some(Self { bytes, length })
    }

    /// Gives the text of the address.
    #[must_use]
    pub fn as_str(&self) -> &str {
        // The bytes come from a text, thus the empty text never occurs.
        let text = self
            .bytes
            .get(..usize::from(self.length))
            .unwrap_or_default();
        core::str::from_utf8(text).unwrap_or_default()
    }
}

impl fmt::Debug for AccountEmail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccountEmail([REDACTED])")
    }
}

/// The maximum length of the identifier of an external key, in bytes. The full name of a key in
/// Google Cloud KMS fits: its longest project, location, key ring and key have 240 bytes with
/// the text between them, and 14 digits stay for the version. An ARN of AWS KMS is shorter.
const EXTERNAL_KEY_LENGTH: usize = 254;

/// The identifier of a key that an external signer holds, for example the name of a KMS key
/// (CRY-13). The signer examines its form.
///
/// The `Debug` form does not show the text. An operator can put a secret in the wrong place.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExternalKeyName {
    bytes: [u8; EXTERNAL_KEY_LENGTH],
    length: u8,
}

impl ExternalKeyName {
    /// Reads an identifier. Gives `None` for an empty text and for more than 254 bytes.
    fn from_text(text: &str) -> Option<Self> {
        if text.is_empty() {
            return None;
        }
        let mut bytes = [0; EXTERNAL_KEY_LENGTH];
        bytes
            .get_mut(..text.len())?
            .copy_from_slice(text.as_bytes());
        let length = u8::try_from(text.len()).ok()?;
        Some(Self { bytes, length })
    }

    /// Gives the text of the identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        // The bytes come from a text, thus the empty text never occurs.
        let text = self
            .bytes
            .get(..usize::from(self.length))
            .unwrap_or_default();
        core::str::from_utf8(text).unwrap_or_default()
    }
}

impl fmt::Debug for ExternalKeyName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExternalKeyName([REDACTED])")
    }
}

/// The length of a `kid`: the base64url text of a SHA-256 digest (CRY-4).
const KEY_ID_LENGTH: usize = 43;

/// The identifier of a signing key, the `kid` (CRY-4).
///
/// The `Debug` form does not show the text. A root key has the same form, and an operator
/// can put it in the wrong place.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct KeyId([u8; KEY_ID_LENGTH]);

impl KeyId {
    /// Reads a `kid`: 43 characters of base64url text. Gives `None` for a different text.
    fn from_text(text: &str) -> Option<Self> {
        let valid = |byte: &u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_');
        let bytes: [u8; KEY_ID_LENGTH] = text.as_bytes().try_into().ok()?;
        bytes.iter().all(valid).then_some(Self(bytes))
    }

    /// Gives the text of the identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        // The bytes are ASCII, thus the empty text never occurs.
        core::str::from_utf8(&self.0).unwrap_or_default()
    }
}

impl fmt::Debug for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyId([REDACTED])")
    }
}

/// The arguments are not a valid auth command (PLT-3).
///
/// An error does not contain the text of an argument, because an argument can be a
/// secret. It gives the position of the argument: 1 is the prefix, 2 is the word after
/// the prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseError {
    /// The arguments have the prefix, but no command name.
    MissingCommand,
    /// The command name is not known.
    UnknownCommand {
        /// The position of the first word that is not known.
        position: usize,
    },
    /// The command does not know an argument.
    UnknownArgument {
        /// The name of the command, for example `keys list`.
        command: &'static str,
        /// The position of the argument.
        position: usize,
    },
    /// The command must have one more argument.
    MissingArgument {
        /// The name of the command, for example `keys revoke`.
        command: &'static str,
    },
    /// An argument does not have the correct form.
    InvalidArgument {
        /// The name of the command, for example `keys revoke`.
        command: &'static str,
        /// The position of the argument.
        position: usize,
    },
    /// The command is in PLT-3, but this release does not have it.
    NotAvailable(&'static str),
    /// An argument is not valid Unicode.
    NotUnicode,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingCommand => f.write_str("the auth command has no name"),
            Self::UnknownCommand { position } => {
                write!(f, "the auth command at position {position} is not known")
            }
            Self::UnknownArgument { command, position } => write!(
                f,
                "the auth command {command} does not know the argument at position {position}"
            ),
            Self::MissingArgument { command } => {
                write!(f, "the auth command {command} must have one more argument")
            }
            Self::InvalidArgument { command, position } => write!(
                f,
                "the argument of the auth command {command} at position {position} is not valid"
            ),
            Self::NotAvailable(name) => {
                write!(
                    f,
                    "the auth command {name} is not available in this release"
                )
            }
            Self::NotUnicode => f.write_str("an argument of the auth command is not valid Unicode"),
        }
    }
}

impl std::error::Error for ParseError {}

impl Command {
    /// Parses the arguments of the application, without the name of the binary.
    ///
    /// Gives `None` if the first argument is not `auth`. Then the arguments are for a
    /// different command of the application.
    ///
    /// # Errors
    ///
    /// Returns a [`ParseError`] if the arguments start with `auth` but are not a valid
    /// auth command.
    pub fn parse<I, S>(args: I) -> Result<Option<Self>, ParseError>
    where
        I: IntoIterator<Item = S>,
        S: Into<OsString>,
    {
        Self::parse_with_prefix(PREFIX, args)
    }

    /// Parses the arguments of the application with the prefix `prefix` in place of
    /// `auth`. The application selects the prefix (PLT-3).
    ///
    /// Gives `None` if the first argument is not `prefix`.
    ///
    /// # Errors
    ///
    /// Returns a [`ParseError`] if the arguments start with `prefix` but are not a valid
    /// auth command.
    pub fn parse_with_prefix<I, S>(prefix: &str, args: I) -> Result<Option<Self>, ParseError>
    where
        I: IntoIterator<Item = S>,
        S: Into<OsString>,
    {
        let mut args = args.into_iter().map(Into::into);
        match args.next() {
            Some(first) if first == prefix => {}
            _ => return Ok(None),
        }
        let words = args
            .map(|arg| arg.into_string().map_err(|_| ParseError::NotUnicode))
            .collect::<Result<Vec<String>, ParseError>>()?;
        let words: Vec<&str> = words.iter().map(String::as_str).collect();
        parse_words(&words).map(Some)
    }
}

/// Parses the words after the prefix.
fn parse_words(words: &[&str]) -> Result<Command, ParseError> {
    let (command, name, rest) = match words {
        [] | ["keys" | "admin" | "oauth"] => return Err(ParseError::MissingCommand),
        ["migrate", "--plan", rest @ ..] => (Command::Migrate { plan: true }, "migrate", rest),
        ["migrate", rest @ ..] => (Command::Migrate { plan: false }, "migrate", rest),
        ["keys", "generate-root", rest @ ..] => {
            (Command::GenerateRootKey, "keys generate-root", rest)
        }
        ["keys", "list", rest @ ..] => (Command::ListKeys, "keys list", rest),
        ["keys", "status", rest @ ..] => (Command::KeyStatus, "keys status", rest),
        ["keys", "add"] | ["keys", "add", "--kms"] => {
            return Err(ParseError::MissingArgument {
                command: "keys add",
            });
        }
        ["keys", "add", "--kms", name, rest @ ..] => {
            let name = ExternalKeyName::from_text(name).ok_or(ParseError::InvalidArgument {
                command: "keys add",
                position: 5,
            })?;
            (Command::AddSigningKey(name), "keys add", rest)
        }
        ["keys", "add", ..] => {
            return Err(ParseError::UnknownArgument {
                command: "keys add",
                position: 4,
            });
        }
        ["keys", "rotate", rest @ ..] => (Command::RotateSigningKey, "keys rotate", rest),
        ["keys", "revoke"] => {
            return Err(ParseError::MissingArgument {
                command: "keys revoke",
            });
        }
        ["keys", "revoke", kid, rest @ ..] => {
            let kid = KeyId::from_text(kid).ok_or(ParseError::InvalidArgument {
                command: "keys revoke",
                position: 4,
            })?;
            (Command::RevokeSigningKey(kid), "keys revoke", rest)
        }
        ["admin", "create"] => {
            return Err(ParseError::MissingArgument {
                command: "admin create",
            });
        }
        ["admin", "create", email, rest @ ..] => {
            let email = AccountEmail::from_text(email).ok_or(ParseError::InvalidArgument {
                command: "admin create",
                position: 4,
            })?;
            (Command::CreateAdministrator(email), "admin create", rest)
        }
        // OAC-15: the JWT comes only from the standard input, never from an argument.
        ["oauth", "apple-secret", rest @ ..] => {
            (Command::CheckAppleSecret, "oauth apple-secret", rest)
        }
        ["openapi", ..] => return Err(ParseError::NotAvailable("openapi")),
        ["doctor", ..] => return Err(ParseError::NotAvailable("doctor")),
        ["keys" | "admin" | "oauth", _, ..] => {
            return Err(ParseError::UnknownCommand { position: 3 });
        }
        [_, ..] => return Err(ParseError::UnknownCommand { position: 2 }),
    };
    if rest.is_empty() {
        Ok(command)
    } else {
        // The prefix, the words of the command, then the first unknown argument.
        let position = 1 + (words.len() - rest.len()) + 1;
        Err(ParseError::UnknownArgument {
            command: name,
            position,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use super::*;

    fn parse(args: &[&str]) -> Result<Option<Command>, ParseError> {
        Command::parse(args.iter().map(OsString::from))
    }

    #[test]
    fn plt_3_arguments_without_the_auth_prefix_are_not_an_auth_command() {
        assert_eq!(parse(&[]), Ok(None));
        assert_eq!(parse(&["serve"]), Ok(None));
        assert_eq!(parse(&["serve", "auth"]), Ok(None));
    }

    #[test]
    fn plt_3_parse_with_prefix_uses_the_prefix_of_the_application() {
        let parse = |args: &[&str]| Command::parse_with_prefix("identity", args.iter().copied());
        assert_eq!(
            parse(&["identity", "migrate"]),
            Ok(Some(Command::Migrate { plan: false }))
        );
        assert_eq!(parse(&["auth", "migrate"]), Ok(None));
        assert_eq!(parse(&["identity"]), Err(ParseError::MissingCommand));
    }

    #[test]
    fn plt_3_auth_migrate_applies_the_migrations() {
        assert_eq!(
            parse(&["auth", "migrate"]),
            Ok(Some(Command::Migrate { plan: false }))
        );
    }

    #[test]
    fn plt_3_auth_migrate_plan_prints_the_migrations() {
        assert_eq!(
            parse(&["auth", "migrate", "--plan"]),
            Ok(Some(Command::Migrate { plan: true }))
        );
    }

    #[test]
    fn plt_3_cry_3_the_keys_commands_parse() {
        assert_eq!(
            parse(&["auth", "keys", "generate-root"]),
            Ok(Some(Command::GenerateRootKey))
        );
        assert_eq!(
            parse(&["auth", "keys", "list"]),
            Ok(Some(Command::ListKeys))
        );
        assert_eq!(
            parse(&["auth", "keys", "status"]),
            Ok(Some(Command::KeyStatus))
        );
    }

    #[test]
    fn plt_3_an_auth_command_without_a_name_is_an_error() {
        assert_eq!(parse(&["auth"]), Err(ParseError::MissingCommand));
        assert_eq!(parse(&["auth", "keys"]), Err(ParseError::MissingCommand));
    }

    #[test]
    fn plt_3_an_unknown_command_is_an_error_that_gives_its_position() {
        assert_eq!(
            parse(&["auth", "frobnicate"]),
            Err(ParseError::UnknownCommand { position: 2 })
        );
        assert_eq!(
            parse(&["auth", "keys", "delete"]),
            Err(ParseError::UnknownCommand { position: 3 })
        );
        let text = ParseError::UnknownCommand { position: 2 }.to_string();
        assert!(text.contains("position 2"), "{text}");
    }

    #[test]
    fn plt_3_an_unknown_argument_is_an_error_that_gives_the_command_and_the_position() {
        assert_eq!(
            parse(&["auth", "migrate", "--force"]),
            Err(ParseError::UnknownArgument {
                command: "migrate",
                position: 3
            })
        );
        assert_eq!(
            parse(&["auth", "migrate", "--plan", "--plan"]),
            Err(ParseError::UnknownArgument {
                command: "migrate",
                position: 4
            })
        );
        assert_eq!(
            parse(&["auth", "keys", "list", "--all"]),
            Err(ParseError::UnknownArgument {
                command: "keys list",
                position: 4
            })
        );
        let text = ParseError::UnknownArgument {
            command: "keys list",
            position: 4,
        }
        .to_string();
        assert!(
            text.contains("keys list") && text.contains("position 4"),
            "{text}"
        );
    }

    /// The text of a secret that an operator puts in the wrong place.
    const SECRET: &str = "c2VjcmV0LXJvb3Qta2V5LXRleHQ";

    /// Gives `true` if the `Display` or the `Debug` form of `error` contains `SECRET`.
    fn shows_the_secret(error: &ParseError) -> bool {
        error.to_string().contains(SECRET) || format!("{error:?}").contains(SECRET)
    }

    #[test]
    fn plt_3_a_parser_error_does_not_contain_the_text_of_a_flag() {
        let flag = format!("--root-key={SECRET}");
        for args in [
            ["auth", "keys", "list", flag.as_str()],
            ["auth", "migrate", "--plan", flag.as_str()],
        ] {
            let error = parse(&args).unwrap_err();
            assert!(!shows_the_secret(&error), "{error:?}");
        }
    }

    #[test]
    fn plt_3_a_parser_error_does_not_contain_the_text_of_a_positional_argument() {
        for args in [
            &["auth", SECRET][..],
            &["auth", "keys", SECRET][..],
            &["auth", "admin", SECRET][..],
            &["auth", "keys", "status", SECRET][..],
            &["auth", "migrate", SECRET][..],
        ] {
            let error = parse(args).unwrap_err();
            assert!(!shows_the_secret(&error), "{args:?}");
        }
    }

    #[test]
    fn plt_3_a_command_of_a_later_issue_is_not_available_yet() {
        for (args, name) in [
            (&["auth", "openapi"][..], "openapi"),
            (&["auth", "doctor"][..], "doctor"),
        ] {
            assert_eq!(parse(args), Err(ParseError::NotAvailable(name)), "{args:?}");
        }
        let text = ParseError::NotAvailable("doctor").to_string();
        assert!(
            text.contains("doctor") && text.contains("not available"),
            "{text}"
        );
    }

    /// The identifier of a signing key: 43 characters of base64url text.
    const KID: &str = "-T7_abcdefghijklmnopqrstuvwxyz0123456789ABC";

    #[test]
    fn plt_3_tok_2_the_signing_key_commands_parse() {
        assert_eq!(
            parse(&["auth", "keys", "rotate"]),
            Ok(Some(Command::RotateSigningKey))
        );
        let Ok(Some(Command::RevokeSigningKey(kid))) = parse(&["auth", "keys", "revoke", KID])
        else {
            panic!("the command must parse");
        };
        assert_eq!(kid.as_str(), KID);
    }

    #[test]
    fn plt_3_tok_2_keys_revoke_needs_the_identifier_of_one_key() {
        assert_eq!(
            parse(&["auth", "keys", "revoke"]),
            Err(ParseError::MissingArgument {
                command: "keys revoke"
            })
        );
        let invalid = ParseError::InvalidArgument {
            command: "keys revoke",
            position: 4,
        };
        let long = format!("{KID}A");
        let other = KID.replace('_', "=");
        for text in [SECRET, long.as_str(), other.as_str(), "", "--all"] {
            let error = parse(&["auth", "keys", "revoke", text]).unwrap_err();
            assert_eq!(error, invalid);
            assert!(!shows_the_secret(&error), "{error:?}");
        }
        assert_eq!(
            parse(&["auth", "keys", "revoke", KID, "x"]),
            Err(ParseError::UnknownArgument {
                command: "keys revoke",
                position: 5
            })
        );
    }

    #[test]
    fn cry_13_keys_add_gets_the_identifier_of_one_external_key() {
        let longest = "a".repeat(254);
        for text in ["arn:aws:kms:eu-west-1:111122223333:key/1234abcd", &longest] {
            let Ok(Some(Command::AddSigningKey(name))) =
                parse(&["auth", "keys", "add", "--kms", text])
            else {
                panic!("the command must parse");
            };
            assert_eq!(name.as_str(), text);
            assert!(!format!("{name:?}").contains(text), "{name:?}");
        }
        for args in [
            &["auth", "keys", "add"][..],
            &["auth", "keys", "add", "--kms"][..],
        ] {
            assert_eq!(
                parse(args),
                Err(ParseError::MissingArgument {
                    command: "keys add"
                })
            );
        }
    }

    #[test]
    fn cry_13_keys_add_refuses_a_different_argument_and_does_not_show_its_text() {
        let long = SECRET.repeat(10);
        let first_refused = &long[..255];
        for text in ["", first_refused] {
            let error = parse(&["auth", "keys", "add", "--kms", text]).unwrap_err();
            let invalid = ParseError::InvalidArgument {
                command: "keys add",
                position: 5,
            };
            assert_eq!(error, invalid);
            assert!(!shows_the_secret(&error), "{error:?}");
        }
        let flag = format!("--kms={SECRET}");
        for (args, position) in [
            (&["auth", "keys", "add", SECRET][..], 4),
            (&["auth", "keys", "add", flag.as_str()][..], 4),
            (&["auth", "keys", "add", SECRET, "--kms"][..], 4),
            (&["auth", "keys", "add", "--kms", "key", SECRET][..], 6),
        ] {
            let error = parse(args).unwrap_err();
            let unknown = ParseError::UnknownArgument {
                command: "keys add",
                position,
            };
            assert_eq!(error, unknown);
            assert!(!shows_the_secret(&error), "{error:?}");
        }
    }

    #[test]
    fn plt_3_adm_4_admin_create_gets_one_email_address() {
        let Ok(Some(Command::CreateAdministrator(email))) =
            parse(&["auth", "admin", "create", " ada@example.com "])
        else {
            panic!("the command must parse");
        };
        assert_eq!(email.as_str(), "ada@example.com");
        assert!(!format!("{email:?}").contains("ada"), "{email:?}");
        assert_eq!(
            parse(&["auth", "admin", "create"]),
            Err(ParseError::MissingArgument {
                command: "admin create"
            })
        );
        assert_eq!(
            parse(&["auth", "admin", "create", "ada@example.com", "x"]),
            Err(ParseError::UnknownArgument {
                command: "admin create",
                position: 5
            })
        );
        let error = parse(&["auth", "admin", "create", SECRET]).unwrap_err();
        assert_eq!(
            error,
            ParseError::InvalidArgument {
                command: "admin create",
                position: 4
            }
        );
        assert!(!shows_the_secret(&error), "{error:?}");
    }

    #[cfg(unix)]
    #[test]
    fn plt_3_an_argument_that_is_not_unicode_is_an_error() {
        use std::os::unix::ffi::OsStringExt as _;
        let args = [
            OsString::from("auth"),
            OsString::from("migrate"),
            OsString::from_vec(vec![0xff]),
        ];
        assert_eq!(Command::parse(args), Err(ParseError::NotUnicode));
    }
}
