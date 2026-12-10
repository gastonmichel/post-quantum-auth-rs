//! The migration files of a store crate and the plan of a run (STO-7).

use core::fmt;

use pqauth_core::store::StoreError;

/// One migration file that a store crate embeds (STO-7, STO-17).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Migration {
    /// The namespace: `kernel` or the name of a feature.
    pub namespace: &'static str,
    /// The version in the namespace. The first file has the version 1.
    pub version: u32,
    /// The SQL text of the file.
    pub sql: &'static str,
}

impl Migration {
    /// Gives the checksum of the file: the SHA-256 digest of its text.
    #[must_use]
    pub fn checksum(&self) -> [u8; 32] {
        pqauth_crypto::digest::sha256(self.sql.as_bytes())
    }
}

/// A row of the table `pqauth_migrations`: a migration that the database got.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    /// The namespace of the migration.
    pub namespace: String,
    /// The version of the migration.
    pub version: u32,
    /// The checksum of the file when the runner applied it.
    pub checksum: Vec<u8>,
}

/// The runner cannot migrate the database, or the database is not current (STO-7).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MigrationError {
    /// The database failed.
    Store(StoreError),
    /// The list of the store crate does not go from the version 1 up by one in a namespace.
    BadList {
        /// The namespace of the file.
        namespace: &'static str,
        /// The version of the file.
        version: u32,
    },
    /// A file that the database got changed after the release. A migration never changes.
    Changed {
        /// The namespace of the migration.
        namespace: String,
        /// The version of the migration.
        version: u32,
    },
    /// The database got a migration that this build does not have. The database is newer.
    Unknown {
        /// The namespace of the migration.
        namespace: String,
        /// The version of the migration.
        version: u32,
    },
    /// The database got a later migration of the namespace, but not this one.
    OutOfOrder {
        /// The namespace of the migration.
        namespace: &'static str,
        /// The version of the migration.
        version: u32,
    },
    /// The schema is older than the embedded migrations. The library must not serve requests.
    Pending {
        /// The count of migrations that the database did not get.
        count: usize,
    },
}

impl fmt::Display for MigrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(error) => write!(f, "the migration failed: {error}"),
            Self::BadList { namespace, version } => write!(
                f,
                "the migration {namespace} {version} is not the next version of its namespace"
            ),
            Self::Changed { namespace, version } => write!(
                f,
                "the migration {namespace} {version} changed after the database got it"
            ),
            Self::Unknown { namespace, version } => write!(
                f,
                "the database has the migration {namespace} {version}, which this build does not have"
            ),
            Self::OutOfOrder { namespace, version } => write!(
                f,
                "the database has a later migration of {namespace}, but not the version {version}"
            ),
            Self::Pending { count } => write!(
                f,
                "the database did not get {count} migrations: run the migrations first"
            ),
        }
    }
}

impl std::error::Error for MigrationError {}

impl From<StoreError> for MigrationError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

/// Gives the migrations that the database did not get, in the sequence of the list.
///
/// # Errors
///
/// [`MigrationError::BadList`] if the versions of a namespace do not go from 1 up by one.
/// [`MigrationError::Unknown`] or [`MigrationError::Changed`] if a row of the database
/// does not agree with the list. [`MigrationError::OutOfOrder`] if the database got a
/// later version of the namespace of a pending migration.
pub fn plan<'a>(
    migrations: &'a [Migration],
    applied: &[Applied],
) -> Result<Vec<&'a Migration>, MigrationError> {
    for (index, migration) in migrations.iter().enumerate() {
        let earlier = migrations
            .iter()
            .take(index)
            .filter(|m| m.namespace == migration.namespace)
            .count();
        if usize::try_from(migration.version).ok() != Some(earlier + 1) {
            return Err(MigrationError::BadList {
                namespace: migration.namespace,
                version: migration.version,
            });
        }
    }
    for row in applied {
        let embedded = migrations
            .iter()
            .find(|m| m.namespace == row.namespace && m.version == row.version)
            .ok_or_else(|| MigrationError::Unknown {
                namespace: row.namespace.clone(),
                version: row.version,
            })?;
        if embedded.checksum().as_slice() != row.checksum.as_slice() {
            return Err(MigrationError::Changed {
                namespace: row.namespace.clone(),
                version: row.version,
            });
        }
    }
    let got = |m: &Migration| {
        applied
            .iter()
            .any(|row| row.namespace == m.namespace && row.version == m.version)
    };
    let pending: Vec<&Migration> = migrations.iter().filter(|m| !got(m)).collect();
    for migration in &pending {
        let later = applied
            .iter()
            .any(|row| row.namespace == migration.namespace && row.version > migration.version);
        if later {
            return Err(MigrationError::OutOfOrder {
                namespace: migration.namespace,
                version: migration.version,
            });
        }
    }
    Ok(pending)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST: [Migration; 3] = [
        Migration {
            namespace: "kernel",
            version: 1,
            sql: "CREATE TABLE a (x int);",
        },
        Migration {
            namespace: "kernel",
            version: 2,
            sql: "CREATE TABLE b (x int);",
        },
        Migration {
            namespace: "credentials",
            version: 1,
            sql: "CREATE TABLE c (x int);",
        },
    ];

    fn applied(migration: &Migration) -> Applied {
        Applied {
            namespace: migration.namespace.to_owned(),
            version: migration.version,
            checksum: migration.checksum().to_vec(),
        }
    }

    #[test]
    fn sto_7_a_new_database_gets_each_migration_in_the_sequence_of_the_list() {
        let pending = plan(&LIST, &[]).unwrap();
        assert_eq!(pending, LIST.iter().collect::<Vec<_>>());
    }

    #[test]
    fn sto_7_a_database_gets_only_the_migrations_that_it_does_not_have() {
        let pending = plan(&LIST, &[applied(&LIST[0])]).unwrap();
        assert_eq!(pending, vec![&LIST[1], &LIST[2]]);
        let all: Vec<Applied> = LIST.iter().map(applied).collect();
        assert_eq!(plan(&LIST, &all).unwrap(), Vec::<&Migration>::new());
    }

    #[test]
    fn sto_7_a_migration_file_that_changed_after_the_database_got_it_is_refused() {
        let mut row = applied(&LIST[0]);
        row.checksum[0] ^= 1;
        assert_eq!(
            plan(&LIST, &[row]),
            Err(MigrationError::Changed {
                namespace: "kernel".to_owned(),
                version: 1
            })
        );
    }

    #[test]
    fn sto_7_a_database_with_a_migration_that_the_build_does_not_have_is_refused() {
        let row = Applied {
            namespace: "kernel".to_owned(),
            version: 3,
            checksum: vec![0; 32],
        };
        assert_eq!(
            plan(&LIST, &[row]),
            Err(MigrationError::Unknown {
                namespace: "kernel".to_owned(),
                version: 3
            })
        );
    }

    #[test]
    fn sto_7_migrations_are_forward_only_and_never_apply_out_of_order() {
        assert_eq!(
            plan(&LIST, &[applied(&LIST[1])]),
            Err(MigrationError::OutOfOrder {
                namespace: "kernel",
                version: 1
            })
        );
    }

    #[test]
    fn sto_7_each_namespace_has_its_own_versions_from_one_up_by_one() {
        let gap = [
            LIST[0],
            LIST[2],
            Migration {
                version: 3,
                ..LIST[1]
            },
        ];
        assert_eq!(
            plan(&gap, &[]),
            Err(MigrationError::BadList {
                namespace: "kernel",
                version: 3
            })
        );
        let twice = [LIST[0], LIST[0]];
        assert!(matches!(
            plan(&twice, &[]),
            Err(MigrationError::BadList { .. })
        ));
    }

    #[test]
    fn sto_7_the_checksum_is_the_sha_256_digest_of_the_file() {
        assert_eq!(
            LIST[0].checksum(),
            pqauth_crypto::digest::sha256(b"CREATE TABLE a (x int);")
        );
        assert_ne!(LIST[0].checksum(), LIST[1].checksum());
    }
}
