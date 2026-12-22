//! The `Describe` trait and the `described!` macro (API-10).
//!
//! The input and output types of an operation implement `Describe`. The
//! description is a JSON Schema fragment in typed form. The `OpenAPI` document
//! comes from it. Thus a dependency that derives schemas is not necessary.

/// The description of a type: a JSON Schema fragment in typed form.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Schema {
    /// No value, for an operation with no input or no output.
    Empty,
    /// A JSON boolean.
    Boolean,
    /// A JSON integer.
    Integer,
    /// A JSON string.
    String,
    /// A value that can be absent.
    Optional(Box<Schema>),
    /// A field that the input can omit, because serde gives it a default value (API-10).
    ///
    /// The `described!` macro gives it for a field with `#[serde(default)]`
    /// or `#[serde(default = "...")]`. The value itself can also be null if
    /// the inner description is [`Schema::Optional`].
    Defaulted(Box<Schema>),
    /// A JSON array of items of one type.
    Array(Box<Schema>),
    /// A JSON object with named fields.
    Object {
        /// The name of the type.
        name: &'static str,
        /// The fields, in the sequence of the declaration.
        fields: Vec<SchemaField>,
    },
}

/// One field of a [`Schema::Object`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaField {
    /// The name of the field on the wire.
    pub name: &'static str,
    /// The description of the value of the field.
    pub schema: Schema,
}

/// A type that gives its own description (API-10).
pub trait Describe {
    /// Gives the description of the type.
    fn describe() -> Schema;
}

impl Describe for () {
    fn describe() -> Schema {
        Schema::Empty
    }
}

impl Describe for bool {
    fn describe() -> Schema {
        Schema::Boolean
    }
}

impl Describe for u64 {
    fn describe() -> Schema {
        Schema::Integer
    }
}

impl Describe for String {
    fn describe() -> Schema {
        Schema::String
    }
}

impl Describe for i32 {
    fn describe() -> Schema {
        Schema::Integer
    }
}

impl Describe for u8 {
    fn describe() -> Schema {
        Schema::Integer
    }
}

/// An identifier or a timestamp is a JSON string on the wire (API-2).
macro_rules! described_as_string {
    ($($name:ty),+) => {$(
        impl Describe for $name {
            fn describe() -> Schema {
                Schema::String
            }
        }
    )+};
}

described_as_string!(
    pqauth_types::UserId,
    pqauth_types::SessionId,
    pqauth_types::ChallengeId,
    pqauth_types::DeviceId,
    pqauth_types::IdentityId,
    pqauth_types::ApiKeyId,
    pqauth_types::OrganizationId,
    pqauth_types::InvitationId,
    pqauth_types::OAuthClientId,
    pqauth_types::OAuthResourceId,
    pqauth_types::OAuthConsentId,
    pqauth_types::PasskeyId,
    pqauth_types::PrincipalId,
    pqauth_types::PrincipalKind,
    pqauth_types::Timestamp
);

impl<T: Describe> Describe for Option<T> {
    fn describe() -> Schema {
        Schema::Optional(Box::new(T::describe()))
    }
}

impl<T: Describe> Describe for Vec<T> {
    fn describe() -> Schema {
        Schema::Array(Box::new(T::describe()))
    }
}

/// Defines a struct and its [`Describe`] implementation together (API-10).
///
/// Each field type must implement `Describe`. Attributes on the struct, for
/// example `#[derive(serde::Deserialize)]`, stay on the struct.
///
/// The description uses the Rust name of each field. Thus the macro refuses
/// each serde attribute that changes the wire form: `rename`, `rename_all`,
/// `skip`, `skip_serializing`, `skip_deserializing` and `flatten`. Other
/// serde attributes, for example `default`, stay:
///
/// ```
/// pqauth_core::described! {
///     #[derive(serde::Deserialize)]
///     struct Input {
///         #[serde(default)]
///         remember: bool,
///     }
/// }
/// ```
///
/// The compiler refuses a field that serde renames:
///
/// ```compile_fail
/// pqauth_core::described! {
///     #[derive(serde::Serialize)]
///     struct Input {
///         #[serde(rename = "emailAddress")]
///         email: String,
///     }
/// }
/// ```
///
/// The compiler refuses a struct that serde renames:
///
/// ```compile_fail
/// pqauth_core::described! {
///     #[derive(serde::Serialize)]
///     #[serde(rename_all = "camelCase")]
///     struct Input {
///         email_address: String,
///     }
/// }
/// ```
///
/// The compiler refuses a field that serde skips:
///
/// ```compile_fail
/// pqauth_core::described! {
///     #[derive(serde::Serialize)]
///     struct Input {
///         #[serde(default, skip)]
///         email: String,
///     }
/// }
/// ```
#[macro_export]
macro_rules! described {
    (
        $(#[$($meta:tt)*])*
        $vis:vis struct $name:ident {
            $($(#[$($field_meta:tt)*])* $field_vis:vis $field:ident: $type:ty),* $(,)?
        }
    ) => {
        $($crate::__described_attribute! { $($meta)* })*
        $($($crate::__described_attribute! { $($field_meta)* })*)*

        $(#[$($meta)*])*
        $vis struct $name {
            $($(#[$($field_meta)*])* $field_vis $field: $type,)*
        }

        impl $crate::describe::Describe for $name {
            fn describe() -> $crate::describe::Schema {
                $crate::describe::Schema::Object {
                    name: stringify!($name),
                    fields: vec![$(
                        $crate::describe::SchemaField {
                            name: stringify!($field),
                            schema: $crate::__described_field! {
                                ($type) $([$($field_meta)*])*
                            },
                        },
                    )*],
                }
            }
        }
    };
}

/// Examines one attribute of a `described!` struct. Not part of the API.
#[doc(hidden)]
#[macro_export]
macro_rules! __described_attribute {
    (serde ( $($inner:tt)* )) => {
        $crate::__described_serde! { $($inner)* }
    };
    ($($other:tt)*) => {};
}

/// Refuses each serde argument that changes the wire form. Not part of the API.
#[doc(hidden)]
#[macro_export]
macro_rules! __described_serde {
    () => {};
    (rename $($rest:tt)*) => { $crate::__described_refuse!(rename); };
    (rename_all $($rest:tt)*) => { $crate::__described_refuse!(rename_all); };
    (skip $($rest:tt)*) => { $crate::__described_refuse!(skip); };
    (skip_serializing $($rest:tt)*) => { $crate::__described_refuse!(skip_serializing); };
    (skip_deserializing $($rest:tt)*) => { $crate::__described_refuse!(skip_deserializing); };
    (flatten $($rest:tt)*) => { $crate::__described_refuse!(flatten); };
    ($first:tt $($rest:tt)*) => { $crate::__described_serde! { $($rest)* } };
}

/// Gives the description of one field from its type and its attributes. Not part of the API.
///
/// A field with a serde `default` argument gets [`Schema::Defaulted`] (API-10).
#[doc(hidden)]
#[macro_export]
macro_rules! __described_field {
    (($type:ty)) => {
        <$type as $crate::describe::Describe>::describe()
    };
    (($type:ty) [serde ( $($inner:tt)* )] $($rest:tt)*) => {
        $crate::__described_default! { ($type) ($($rest)*) $($inner)* }
    };
    (($type:ty) [$($other:tt)*] $($rest:tt)*) => {
        $crate::__described_field! { ($type) $($rest)* }
    };
}

/// Looks for the `default` argument in one serde attribute of a field. Not part of the API.
#[doc(hidden)]
#[macro_export]
macro_rules! __described_default {
    (($type:ty) ($($rest:tt)*)) => {
        $crate::__described_field! { ($type) $($rest)* }
    };
    (($type:ty) ($($rest:tt)*) default $($tail:tt)*) => {
        $crate::describe::Schema::Defaulted(::std::boxed::Box::new(
            <$type as $crate::describe::Describe>::describe(),
        ))
    };
    (($type:ty) ($($rest:tt)*) $first:tt $($tail:tt)*) => {
        $crate::__described_default! { ($type) ($($rest)*) $($tail)* }
    };
}

/// Stops the compilation with a message that names the serde argument. Not part of the API.
#[doc(hidden)]
#[macro_export]
macro_rules! __described_refuse {
    ($argument:ident) => {
        compile_error!(concat!(
            "described!: the serde argument `",
            stringify!($argument),
            "` changes the wire form, and the description uses the Rust name of each field"
        ));
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    crate::described! {
        #[derive(serde::Serialize)]
        struct WireInput {
            #[serde(default)]
            email: String,
            remember: Option<bool>,
            tags: Vec<String>,
        }
    }

    #[test]
    fn api_10_the_field_names_of_a_description_are_the_keys_of_the_json() {
        let input = WireInput {
            email: String::from("ada@example.com"),
            remember: Some(true),
            tags: Vec::new(),
        };
        let json = serde_json::to_value(&input).unwrap();
        let mut keys: Vec<&str> = json
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        let Schema::Object { fields, .. } = WireInput::describe() else {
            panic!("the description is not an object");
        };
        let mut names: Vec<&str> = fields.iter().map(|field| field.name).collect();
        names.sort_unstable();
        assert_eq!(names, keys);
    }

    crate::described! {
        /// The input of a test operation.
        #[derive(Debug, Clone, PartialEq, Eq)]
        struct SignInInput {
            /// The email address.
            email: String,
            /// The password.
            password: String,
            /// The flag that keeps the session for a long time.
            remember: Option<bool>,
        }
    }

    #[test]
    fn api_10_the_macro_defines_a_struct_and_its_description() {
        let input = SignInInput {
            email: String::from("ada@example.com"),
            password: String::from("correct horse battery staple"),
            remember: None,
        };
        assert_eq!(input.email, "ada@example.com");
        assert_eq!(
            SignInInput::describe(),
            Schema::Object {
                name: "SignInInput",
                fields: vec![
                    SchemaField {
                        name: "email",
                        schema: Schema::String,
                    },
                    SchemaField {
                        name: "password",
                        schema: Schema::String,
                    },
                    SchemaField {
                        name: "remember",
                        schema: Schema::Optional(Box::new(Schema::Boolean)),
                    },
                ],
            }
        );
    }

    fn always() -> bool {
        true
    }

    crate::described! {
        #[derive(serde::Deserialize)]
        struct DefaultedInput {
            /// The email address.
            email: String,
            #[serde(default)]
            keep: bool,
            /// The flag that keeps the session.
            #[serde(default = "always")]
            remember: bool,
            #[serde(default)]
            name: Option<String>,
        }
    }

    #[test]
    fn api_10_a_field_with_a_serde_default_has_a_defaulted_description() {
        let input: DefaultedInput = serde_json::from_str(r#"{"email":"ada@example.com"}"#).unwrap();
        assert!(!input.keep && input.remember && input.name.is_none());
        assert_eq!(input.email, "ada@example.com");
        let Schema::Object { fields, .. } = DefaultedInput::describe() else {
            panic!("the description is not an object");
        };
        let schemas: Vec<Schema> = fields.into_iter().map(|field| field.schema).collect();
        assert_eq!(
            schemas,
            [
                Schema::String,
                Schema::Defaulted(Box::new(Schema::Boolean)),
                Schema::Defaulted(Box::new(Schema::Boolean)),
                Schema::Defaulted(Box::new(Schema::Optional(Box::new(Schema::String)))),
            ]
        );
    }

    #[test]
    fn api_10_the_description_of_a_list_names_the_type_of_its_items() {
        assert_eq!(
            Vec::<u64>::describe(),
            Schema::Array(Box::new(Schema::Integer))
        );
        assert_eq!(<()>::describe(), Schema::Empty);
    }
}
