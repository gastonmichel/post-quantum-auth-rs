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
#[macro_export]
macro_rules! described {
    (
        $(#[$meta:meta])*
        $vis:vis struct $name:ident {
            $($(#[$field_meta:meta])* $field_vis:vis $field:ident: $type:ty),* $(,)?
        }
    ) => {
        $(#[$meta])*
        $vis struct $name {
            $($(#[$field_meta])* $field_vis $field: $type,)*
        }

        impl $crate::describe::Describe for $name {
            fn describe() -> $crate::describe::Schema {
                $crate::describe::Schema::Object {
                    name: stringify!($name),
                    fields: vec![$(
                        $crate::describe::SchemaField {
                            name: stringify!($field),
                            schema: <$type as $crate::describe::Describe>::describe(),
                        },
                    )*],
                }
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn api_10_the_description_of_a_list_names_the_type_of_its_items() {
        assert_eq!(
            Vec::<u64>::describe(),
            Schema::Array(Box::new(Schema::Integer))
        );
        assert_eq!(<()>::describe(), Schema::Empty);
    }
}
