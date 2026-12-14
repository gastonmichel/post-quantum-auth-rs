//! The commands and the parser of the arguments (PLT-3).

use core::fmt;
use std::ffi::OsString;

/// The prefix of each auth command (PLT-3).
const PREFIX: &str = "auth";

/// An auth command (PLT-3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Command {
    /// `auth migrate`: apply the migrations. `auth migrate --plan`: print the SQL of the
    /// migrations that the database did not get, and apply nothing (STO-7).
    Migrate {
        /// `true` for `--plan`.
        plan: bool,
    },
    /// `auth keys generate-root`: print a new root key (CRY-3). This command does not
    /// use the `Auth` value. Run it with [`generate_root_key`](crate::generate_root_key).
    GenerateRootKey,
    /// `auth keys rotate`: start a rotation of the signing keys (TOK-2).
    RotateKeys,
    /// `auth keys list`: print the versions of the root key ring (CRY-3).
    ListKeys,
    /// `auth keys status`: print the count of rows that use each root key version (CRY-3).
    KeyStatus,
}

/// The arguments are not a valid auth command (PLT-3).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseError {
    /// The arguments have the prefix, but no command name.
    MissingCommand,
    /// The command name is not known.
    UnknownCommand(String),
    /// The command does not know this argument.
    UnknownArgument(String),
    /// The command is in PLT-3, but this release does not have it.
    NotAvailable(&'static str),
    /// An argument is not valid Unicode.
    NotUnicode,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingCommand => f.write_str("the auth command has no name"),
            Self::UnknownCommand(name) => write!(f, "the auth command {name} is not known"),
            Self::UnknownArgument(argument) => {
                write!(f, "the auth command does not know the argument {argument}")
            }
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
        let mut args = args.into_iter().map(Into::into);
        match args.next() {
            Some(first) if first == PREFIX => {}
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
    let (command, rest) = match words {
        [] | ["keys" | "admin"] => return Err(ParseError::MissingCommand),
        ["migrate", "--plan", rest @ ..] => (Command::Migrate { plan: true }, rest),
        ["migrate", rest @ ..] => (Command::Migrate { plan: false }, rest),
        ["keys", "generate-root", rest @ ..] => (Command::GenerateRootKey, rest),
        ["keys", "rotate", rest @ ..] => (Command::RotateKeys, rest),
        ["keys", "list", rest @ ..] => (Command::ListKeys, rest),
        ["keys", "status", rest @ ..] => (Command::KeyStatus, rest),
        ["keys", "add", ..] => return Err(ParseError::NotAvailable("keys add")),
        ["keys", "revoke", ..] => return Err(ParseError::NotAvailable("keys revoke")),
        ["admin", "create", ..] => return Err(ParseError::NotAvailable("admin create")),
        ["openapi", ..] => return Err(ParseError::NotAvailable("openapi")),
        ["doctor", ..] => return Err(ParseError::NotAvailable("doctor")),
        [group @ ("keys" | "admin"), name, ..] => {
            return Err(ParseError::UnknownCommand(format!("{group} {name}")));
        }
        [name, ..] => return Err(ParseError::UnknownCommand((*name).to_owned())),
    };
    match rest.first() {
        None => Ok(command),
        Some(argument) => Err(ParseError::UnknownArgument((*argument).to_owned())),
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
            parse(&["auth", "keys", "rotate"]),
            Ok(Some(Command::RotateKeys))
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
    fn plt_3_an_unknown_command_is_an_error_that_names_it() {
        assert_eq!(
            parse(&["auth", "frobnicate"]),
            Err(ParseError::UnknownCommand("frobnicate".to_owned()))
        );
        assert_eq!(
            parse(&["auth", "keys", "delete"]),
            Err(ParseError::UnknownCommand("keys delete".to_owned()))
        );
        let text = ParseError::UnknownCommand("frobnicate".to_owned()).to_string();
        assert!(text.contains("frobnicate"), "{text}");
    }

    #[test]
    fn plt_3_an_unknown_argument_is_an_error_that_names_it() {
        assert_eq!(
            parse(&["auth", "migrate", "--force"]),
            Err(ParseError::UnknownArgument("--force".to_owned()))
        );
        assert_eq!(
            parse(&["auth", "migrate", "--plan", "--plan"]),
            Err(ParseError::UnknownArgument("--plan".to_owned()))
        );
        assert_eq!(
            parse(&["auth", "keys", "list", "--all"]),
            Err(ParseError::UnknownArgument("--all".to_owned()))
        );
        let text = ParseError::UnknownArgument("--force".to_owned()).to_string();
        assert!(text.contains("--force"), "{text}");
    }

    #[test]
    fn plt_3_a_command_of_a_later_issue_is_not_available_yet() {
        for (args, name) in [
            (&["auth", "keys", "add"][..], "keys add"),
            (&["auth", "keys", "add", "--kms", "arn"][..], "keys add"),
            (&["auth", "keys", "revoke"][..], "keys revoke"),
            (&["auth", "admin", "create"][..], "admin create"),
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
