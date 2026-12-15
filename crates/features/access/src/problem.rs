//! The problems that the builder finds (ACC-1, ARC-10).

use core::fmt;

/// A problem in the definitions of the resources and the roles (ACC-1).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AccessProblem {
    /// The name of a resource is not valid.
    InvalidResource {
        /// The text that the application gave.
        resource: String,
    },
    /// The name of an action is not valid.
    InvalidAction {
        /// The resource that has the action.
        resource: String,
        /// The text that the application gave.
        action: String,
    },
    /// The name of a role is not valid.
    InvalidRole {
        /// The text that the application gave.
        role: String,
    },
    /// The builder got the resource more than one time.
    DuplicateResource {
        /// The resource.
        resource: String,
    },
    /// The resource has the action more than one time.
    DuplicateAction {
        /// The resource.
        resource: String,
        /// The action.
        action: String,
    },
    /// The builder got the role more than one time.
    DuplicateRole {
        /// The role.
        role: String,
    },
    /// The resource has no action.
    NoActions {
        /// The resource.
        resource: String,
    },
    /// A rule of the role has an empty list of actions.
    RuleWithoutActions {
        /// The role.
        role: String,
        /// The resource of the rule.
        resource: String,
    },
    /// A rule of the role names a resource that the builder does not have.
    UnknownResource {
        /// The role.
        role: String,
        /// The resource of the rule.
        resource: String,
    },
    /// A rule of the role names an action that the resource does not have.
    UnknownAction {
        /// The role.
        role: String,
        /// The resource of the rule.
        resource: String,
        /// The action of the rule.
        action: String,
    },
}

impl fmt::Display for AccessProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidResource { resource } => {
                write!(f, "the resource name {resource:?} is not valid")
            }
            Self::InvalidAction { resource, action } => write!(
                f,
                "the action name {action:?} of the resource {resource:?} is not valid"
            ),
            Self::InvalidRole { role } => write!(f, "the role name {role:?} is not valid"),
            Self::DuplicateResource { resource } => {
                write!(f, "the resource {resource:?} has more than one definition")
            }
            Self::DuplicateAction { resource, action } => write!(
                f,
                "the resource {resource:?} has the action {action:?} more than one time"
            ),
            Self::DuplicateRole { role } => {
                write!(f, "the role {role:?} has more than one definition")
            }
            Self::NoActions { resource } => write!(f, "the resource {resource:?} has no action"),
            Self::RuleWithoutActions { role, resource } => write!(
                f,
                "a rule of the role {role:?} for the resource {resource:?} has no action"
            ),
            Self::UnknownResource { role, resource } => write!(
                f,
                "the role {role:?} names the resource {resource:?}, but no definition has it"
            ),
            Self::UnknownAction {
                role,
                resource,
                action,
            } => write!(
                f,
                "the role {role:?} names the action {action:?}, but the resource {resource:?} does not have it"
            ),
        }
    }
}

/// The builder found one or more problems in the definitions (ACC-1, ARC-10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessError {
    pub(crate) problems: Vec<AccessProblem>,
}

impl AccessError {
    /// Gives each problem that the builder found.
    #[must_use]
    pub fn problems(&self) -> &[AccessProblem] {
        &self.problems
    }
}

impl fmt::Display for AccessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the definitions of the permissions are not valid:")?;
        for problem in &self.problems {
            write!(f, "\n- {problem}")?;
        }
        Ok(())
    }
}

impl std::error::Error for AccessError {}
