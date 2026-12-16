-- The tables of the organizations: the organizations, the members and their roles, the
-- preferred organization of a session, and the invitations (ORG-1, ORG-2, ORG-3, ORG-4, STO-11).
-- Each table is STRICT (STO-13).
-- Each foreign key names its delete action, and each foreign key column has an index
-- (STO-14).

-- One row for each organization. The id is the identifier of its principal (STO-20). The time
-- of the soft delete is on the principal (STO-19). Thus a deleted organization keeps its slug
-- until the purge. owner_count is the count of the members with the role owner who are not
-- deleted (ORG-4). It can be zero only while the organization is deleted.
CREATE TABLE pqauth_organizations (
    id TEXT PRIMARY KEY CHECK (length(id) = 36),
    kind TEXT NOT NULL CHECK (kind = 'organization'),
    name TEXT NOT NULL CHECK (name <> ''),
    slug TEXT NOT NULL UNIQUE CHECK (length(slug) BETWEEN 3 AND 48),
    logo_url TEXT CHECK (logo_url <> ''),
    owner_count INTEGER NOT NULL CHECK (owner_count >= 0),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    FOREIGN KEY (id, kind) REFERENCES pqauth_principals (id, kind) ON DELETE CASCADE
) STRICT;

-- The index of the composite foreign key (STO-14, STO-20).
CREATE INDEX pqauth_organizations_id_kind ON pqauth_organizations (id, kind);

-- One row for each member. source tells how the user became a member. The primary key starts
-- with organization_id. Thus it is also the index of that foreign key.
CREATE TABLE pqauth_memberships (
    organization_id TEXT NOT NULL REFERENCES pqauth_organizations (id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES pqauth_users (id) ON DELETE CASCADE,
    source TEXT NOT NULL CHECK (source IN ('manual', 'invitation')),
    created_at INTEGER NOT NULL,
    PRIMARY KEY (organization_id, user_id)
) STRICT;

CREATE INDEX pqauth_memberships_user_id ON pqauth_memberships (user_id);
-- The pages of the member list use this sequence (API-8).
CREATE INDEX pqauth_memberships_position
    ON pqauth_memberships (organization_id, created_at, user_id);

-- The roles of a member, one row for each role (STO-11, ACC-1). The primary key starts with
-- the columns of the foreign key. Thus it is also its index.
CREATE TABLE pqauth_membership_roles (
    organization_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role <> ''),
    PRIMARY KEY (organization_id, user_id, role),
    FOREIGN KEY (organization_id, user_id)
        REFERENCES pqauth_memberships (organization_id, user_id) ON DELETE CASCADE
) STRICT;

-- The preferred organization of a session (ORG-2). It is only for a user interface.
CREATE TABLE pqauth_session_organizations (
    session_id TEXT PRIMARY KEY REFERENCES pqauth_sessions (id) ON DELETE CASCADE,
    organization_id TEXT NOT NULL REFERENCES pqauth_organizations (id) ON DELETE CASCADE
) STRICT;

CREATE INDEX pqauth_session_organizations_organization_id
    ON pqauth_session_organizations (organization_id);

-- One row for each invitation (ORG-3). The store has only the digest of the token (CRY-5). The
-- expiry is not a state. inviter_id is null after the purge of the inviter, and the invitation
-- then does not operate.
CREATE TABLE pqauth_invitations (
    id TEXT PRIMARY KEY CHECK (length(id) = 36),
    organization_id TEXT NOT NULL REFERENCES pqauth_organizations (id) ON DELETE CASCADE,
    email_normalized TEXT NOT NULL CHECK (email_normalized <> ''),
    inviter_id TEXT REFERENCES pqauth_users (id) ON DELETE SET NULL,
    token_digest BLOB NOT NULL UNIQUE CHECK (length(token_digest) = 32),
    status TEXT NOT NULL CHECK (status IN ('pending', 'accepted', 'rejected', 'canceled')),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
) STRICT;

-- One pending invitation for each organization and address.
CREATE UNIQUE INDEX pqauth_invitations_pending
    ON pqauth_invitations (organization_id, email_normalized) WHERE status = 'pending';
-- The pages of the list of an organization use this sequence (API-8).
CREATE INDEX pqauth_invitations_position ON pqauth_invitations (organization_id, id);
CREATE INDEX pqauth_invitations_inviter_id ON pqauth_invitations (inviter_id);
-- The pages of the invitations to an address use this sequence (API-8).
CREATE INDEX pqauth_invitations_email
    ON pqauth_invitations (email_normalized, id) WHERE status = 'pending';
-- The maintenance call uses this sequence (STO-9).
CREATE INDEX pqauth_invitations_expires_at ON pqauth_invitations (expires_at);

-- The roles of an invitation, one row for each role (STO-11, ACC-1). The primary key starts with
-- the column of the foreign key. Thus it is also its index.
CREATE TABLE pqauth_invitation_roles (
    invitation_id TEXT NOT NULL REFERENCES pqauth_invitations (id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role <> ''),
    PRIMARY KEY (invitation_id, role)
) STRICT;
