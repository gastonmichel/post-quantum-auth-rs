// `cargo xtask client` wrote this file from the route table (API-11). Do not change it by hand.

import type { CallOptions, Operation, Result, Send } from "./transport.ts";

export type AnswerInvitationInput = {
  id?: string | null;
  token?: string | null;
};

export type ApiKeyList = {
  api_keys: Array<ApiKeyOutput>;
};

export type ApiKeyOutput = {
  created_at: string;
  created_by?: string | null;
  display_prefix: string;
  expires_at?: string | null;
  id: string;
  last_used_at?: string | null;
  name: string;
  owner_id: string;
  rate_limit?: number | null;
  scopes: Array<string>;
};

export type AssertionCredential = {
  id: string;
  rawId: string;
  response: AssertionResponse;
  type: string;
};

export type AssertionResponse = {
  authenticatorData: string;
  clientDataJSON: string;
  signature: string;
  userHandle?: string;
};

export type AttestationResponse = {
  attestationObject: string;
  clientDataJSON: string;
  transports?: Array<string>;
};

export type AuthenticatorSelection = {
  requireResidentKey: boolean;
  residentKey: string;
  userVerification: string;
};

export type AuthorizeInput = {
  client_id?: string | null;
  code_challenge?: string | null;
  code_challenge_method?: string | null;
  id_token_hint?: string | null;
  max_age?: string | null;
  nonce?: string | null;
  prompt?: string | null;
  redirect_uri?: string | null;
  request?: string | null;
  request_uri?: string | null;
  resource?: string | null;
  response_mode?: string | null;
  response_type?: string | null;
  scope?: string | null;
  state?: string | null;
};

export type BanOutput = {
  banned_by?: string | null;
  created_at: string;
  expires_at?: string | null;
  reason: string;
};

export type Capabilities = {
  api_version: string;
  classical_passkeys?: boolean | null;
  crypto_suite: string;
  features: Array<string>;
  global_roles: Array<RoleView>;
  id_token_sign_in?: Array<string> | null;
  organization_roles: Array<RoleView>;
  password_policy?: PasswordPolicyView | null;
  providers: Array<ProviderView>;
  relaxed_device_confirmation: boolean;
  sign_in_methods: Array<string>;
  sign_up_with_passkey?: boolean | null;
};

export type ChallengeView = {
  binding?: string | null;
  expires_at: string;
  id: string;
  methods: Array<string>;
  trust_device_available: boolean;
};

export type ChangePasswordInput = {
  current_password: string;
  new_password: string;
};

export type ChangeUserInput = {
  image_url?: string | null;
  name?: string | null;
};

export type CheckResetOutput = {
  expires_at: string;
  status: string;
};

export type ClientList = {
  clients: Array<ClientOutput>;
  next_cursor?: string | null;
};

export type ClientOutput = {
  client_id: string;
  consent_policy: string;
  created_at: string;
  grant_types: Array<string>;
  name: string;
  post_logout_redirect_uris: Array<string>;
  redirect_uris: Array<string>;
  resources: Array<string>;
  scopes: Array<string>;
  subject_type: string;
  token_endpoint_auth_method: string;
  token_format?: string | null;
  token_lifetime?: number | null;
  updated_at: string;
};

export type CodeInput = {
  code: string;
};

export type CompleteEmailSignInInput = {
  challenge_id?: string | null;
  code?: string | null;
  token?: string | null;
};

export type CompleteEmailStepUpInput = {
  token: string;
};

export type ConfirmEmailChangeInput = {
  token: string;
};

export type ConfirmEmailChangeOutput = {
  status: string;
};

export type ConsentList = {
  consents: Array<ConsentOutput>;
  next_cursor?: string | null;
};

export type ConsentOutput = {
  client_id: string;
  client_name: string;
  created_at: string;
  id: string;
  resource: string;
  resource_name?: string | null;
  scopes: Array<string>;
  updated_at: string;
};

export type CreateClientInput = {
  consent_policy?: string | null;
  grant_types: Array<string>;
  name: string;
  post_logout_redirect_uris?: Array<string>;
  redirect_uris?: Array<string>;
  resources?: Array<string>;
  scopes?: Array<string>;
  subject_type?: string | null;
  token_endpoint_auth_method: string;
  token_format?: string | null;
  token_lifetime?: number | null;
};

export type CreateKeyInput = {
  expires_at?: string | null;
  name: string;
  no_expiry?: boolean;
  rate_limit?: number | null;
  scopes: Array<string>;
};

export type CreateOrganizationInput = {
  logo_url?: string | null;
  name: string;
  slug: string;
};

export type CreateResourceInput = {
  identifier: string;
  name: string;
  scopes?: Array<string>;
  token_format?: string | null;
  token_lifetime?: number | null;
};

export type CreateUserInput = {
  email: string;
  name?: string | null;
  roles?: Array<string>;
  send_link?: boolean;
};

export type CreatedClient = {
  client: ClientOutput;
  client_secret?: string | null;
};

export type CreatedKey = {
  api_key: ApiKeyOutput;
  secret: string;
};

export type CreatedUser = {
  id: string;
};

export type CreationOptions = {
  attestation: string;
  authenticatorSelection: AuthenticatorSelection;
  challenge: string;
  excludeCredentials: Array<CredentialDescriptor>;
  extensions: Extensions;
  pubKeyCredParams: Array<CredentialParameters>;
  rp: RelyingPartyEntity;
  timeout: number;
  user: UserEntity;
};

export type CredentialDescriptor = {
  id: string;
  transports: Array<string>;
  type: string;
};

export type CredentialParameters = {
  alg: number;
  type: string;
};

export type CredentialProperties = {
  rk?: boolean;
};

export type CurrentSession = {
  preferred_organization_id?: string | null;
  session?: SessionView | null;
  user?: UserView | null;
};

export type DenySignInInput = {
  token: string;
};

export type DeviceList = {
  items: Array<DeviceSummary>;
};

export type DeviceSummary = {
  created_at: string;
  current: boolean;
  expires_at: string;
  id: string;
  label?: string | null;
  last_used_at: string;
  skip_second_factor_until?: string | null;
};

export type EndSessionInput = {
  client_id?: string | null;
  id_token_hint?: string | null;
  post_logout_redirect_uri?: string | null;
  state?: string | null;
};

export type EnrollmentOutput = {
  recovery_codes: Array<string>;
  session: SessionView;
  status: string;
  user: UserView;
};

export type ExchangeHandoffInput = {
  code: string;
  code_verifier: string;
};

export type ExtensionResults = {
  credProps?: CredentialProperties;
};

export type Extensions = {
  credProps: boolean;
};

export type FormCallbackInput = {
  code?: string | null;
  error?: string | null;
  iss?: string | null;
  state?: string | null;
  user?: string | null;
};

export type Health = {
  status: string;
};

export type IdTokenOptionsInput = Record<string, unknown>;

export type IdTokenOptionsOutput = {
  client_id: string;
  expires_at: string;
  nonce: string;
};

export type IdTokenSignInInput = {
  id_token: string;
  nonce: string;
};

export type IdentityList = {
  identities: Array<IdentityView>;
};

export type IdentityOutput = {
  credential: string;
  key_id?: string | null;
  principal: PrincipalOutput;
  scopes?: Array<string> | null;
  session_id?: string | null;
};

export type IdentityView = {
  email?: string | null;
  id: string;
  linked_at: string;
  provider: string;
};

export type InteractionOutput = {
  redirect_to?: string | null;
  request?: RequestOutput | null;
  status: string;
};

export type InvitationList = {
  items: Array<InvitationOutput>;
  next_cursor?: string | null;
};

export type InvitationOutput = {
  created_at: string;
  email: string;
  expired: boolean;
  expires_at: string;
  id: string;
  inviter_id?: string | null;
  roles: Array<string>;
  status: string;
};

export type InvitingOrganization = {
  id: string;
  logo_url?: string | null;
  name: string;
  slug: string;
};

export type KeySetOutput = {
  keys: Array<PublicKey>;
};

export type LogoutOutput = {
  redirect_to?: string | null;
  session_ended: boolean;
};

export type LogoutRequestOutput = {
  client_name?: string | null;
  ends_session: boolean;
  redirect_host?: string | null;
};

export type MemberCount = {
  count: number;
};

export type MemberList = {
  items: Array<MemberOutput>;
  next_cursor?: string | null;
};

export type MemberOutput = {
  created_at: string;
  email?: string | null;
  name?: string | null;
  roles: Array<string>;
  user_id: string;
};

export type OAuthIntrospectionOutput = {
  active: boolean;
  aud?: string | null;
  client_id?: string | null;
  exp?: number | null;
  iat?: number | null;
  iss?: string | null;
  scope?: string | null;
  sub?: string | null;
  token_type?: string | null;
};

export type OAuthMetadataOutput = {
  authorization_endpoint: string;
  authorization_response_iss_parameter_supported: boolean;
  claims_parameter_supported: boolean;
  claims_supported: Array<string>;
  code_challenge_methods_supported: Array<string>;
  end_session_endpoint: string;
  grant_types_supported: Array<string>;
  id_token_signing_alg_values_supported: Array<string>;
  introspection_endpoint: string;
  introspection_endpoint_auth_methods_supported: Array<string>;
  issuer: string;
  jwks_uri: string;
  request_parameter_supported: boolean;
  request_uri_parameter_supported: boolean;
  response_modes_supported: Array<string>;
  response_types_supported: Array<string>;
  revocation_endpoint: string;
  revocation_endpoint_auth_methods_supported: Array<string>;
  scopes_supported: Array<string>;
  subject_types_supported: Array<string>;
  token_endpoint: string;
  token_endpoint_auth_methods_supported: Array<string>;
  userinfo_endpoint: string;
};

export type OAuthResourceMetadataOutput = {
  authorization_servers: Array<string>;
  bearer_methods_supported: Array<string>;
  resource: string;
  resource_name: string;
  scopes_supported?: Array<string> | null;
};

export type OAuthRevocationOutput = Record<string, unknown>;

export type OAuthTokenInput = {
  client_assertion?: string | null;
  client_id?: string | null;
  client_secret?: string | null;
  code?: string | null;
  code_verifier?: string | null;
  grant_type?: string | null;
  redirect_uri?: string | null;
  refresh_token?: string | null;
  resource?: string | null;
  scope?: string | null;
};

export type OAuthTokenOutput = {
  access_token: string;
  expires_in: number;
  id_token?: string | null;
  refresh_token?: string | null;
  scope: string;
  token_type: string;
};

export type OAuthTokenReference = {
  client_assertion?: string | null;
  client_id?: string | null;
  client_secret?: string | null;
  token?: string | null;
};

export type OAuthUserInfoInput = {
  access_token?: string | null;
};

export type OAuthUserInfoOutput = {
  email?: string | null;
  email_verified?: boolean | null;
  name?: string | null;
  picture?: string | null;
  sub: string;
  updated_at?: number | null;
};

export type OpenApiDocument = {
  openapi: string;
};

export type OrganizationList = {
  items: Array<OrganizationOutput>;
  next_cursor?: string | null;
};

export type OrganizationOutput = {
  created_at: string;
  id: string;
  logo_url?: string | null;
  name: string;
  roles: Array<string>;
  slug: string;
  updated_at: string;
};

export type PasskeyList = {
  passkeys: Array<PasskeyOutput>;
};

export type PasskeyOutput = {
  algorithm: number;
  backed_up: boolean;
  backup_eligible: boolean;
  created_at: string;
  id: string;
  last_used_at?: string | null;
  name: string;
  strength: string;
};

export type PasskeySignInInput = {
  credential: AssertionCredential;
  remember_me?: boolean;
};

export type PasskeySignInOptionsInput = Record<string, unknown>;

export type PasswordPolicyView = {
  max_length: number;
  min_length: number;
};

export type PermissionsOutput = {
  allowed: boolean;
  granted: Array<string>;
};

export type PlanOutput = {
  made_at: string;
  rows: Array<PlannedTable>;
};

export type PlannedTable = {
  rows: number;
  table: string;
};

export type PreferredOrganizationInput = {
  organization_id: string;
};

export type PrincipalOutput = {
  id: string;
  kind: string;
};

export type Problem = {
  code: string;
  detail?: string;
  disabled_until?: string;
  errors?: Array<{
    code: string;
    field: string;
  }>;
  methods?: Array<string>;
  request_id: string;
  status: number;
  title: string;
  type: string;
};

export type ProviderView = {
  id: string;
  name: string;
};

export type PublicKey = {
  alg: string;
  kid: string;
  kty: string;
  pub: string;
  use: string;
};

export type ReceivedInvitation = {
  created_at: string;
  expires_at: string;
  id: string;
  inviter_name?: string | null;
  organization: InvitingOrganization;
  roles: Array<string>;
};

export type ReceivedInvitationList = {
  items: Array<ReceivedInvitation>;
  next_cursor?: string | null;
};

export type RecoveryCodes = {
  recovery_codes: Array<string>;
};

export type RegistrationCredential = {
  clientExtensionResults?: ExtensionResults;
  id: string;
  rawId: string;
  response: AttestationResponse;
  type: string;
};

export type RelyingPartyEntity = {
  id: string;
  name: string;
};

export type RequestCodeOutput = {
  expires_at: string;
  status: string;
};

export type RequestEmailChangeInput = {
  email: string;
};

export type RequestEmailChangeOutput = Record<string, unknown>;

export type RequestEmailSignInInput = {
  email: string;
  name?: string | null;
  remember_me?: boolean;
};

export type RequestEmailSignInOutput = {
  binding?: string | null;
  challenge_id: string;
  expires_at: string;
  status: string;
};

export type RequestEmailStepUpOutput = {
  expires_at: string;
  status: string;
};

export type RequestOptions = {
  allowCredentials: Array<CredentialDescriptor>;
  challenge: string;
  rpId: string;
  timeout: number;
  userVerification: string;
};

export type RequestOutput = {
  client_id: string;
  client_name: string;
  redirect_host?: string | null;
  request_id: string;
  resource: string;
  resource_name?: string | null;
  scopes: Array<string>;
};

export type RequestResetInput = {
  email: string;
};

export type RequestResetOutput = Record<string, unknown>;

export type RequestVerificationInput = {
  email: string;
};

export type RequestVerificationOutput = Record<string, unknown>;

export type ResetPasswordInput = {
  password: string;
  token: string;
};

export type ResetTokenInput = {
  token: string;
};

export type ResourceList = {
  next_cursor?: string | null;
  resources: Array<ResourceOutput>;
};

export type ResourceOutput = {
  created_at: string;
  id: string;
  identifier: string;
  name: string;
  scopes: Array<string>;
  token_format: string;
  token_lifetime?: number | null;
  updated_at: string;
};

export type RevokeSessionsInput = {
  keep_current?: boolean;
};

export type RoleView = {
  name: string;
  permissions: Array<string>;
};

export type RotatedSecret = {
  client_secret: string;
};

export type SessionList = {
  items: Array<SessionSummary>;
};

export type SessionSummary = {
  created_at: string;
  current: boolean;
  expires_at: string;
  id: string;
  ip?: string | null;
  last_seen_at: string;
  methods: Array<string>;
  user_agent?: string | null;
};

export type SessionView = {
  assurance: number;
  expires_at: string;
  id: string;
  methods?: Array<string> | null;
};

export type SetPasswordInput = {
  password: string;
};

export type SignInInput = {
  email: string;
  password: string;
  remember_me?: boolean;
};

export type SignInMethods = {
  factors: Array<string>;
  passkeys: number;
  password: boolean;
  providers: Array<ProviderView>;
};

export type SignInOutput = {
  challenge?: ChallengeView | null;
  session?: SessionView | null;
  status: string;
  user?: UserView | null;
};

export type SignUpInput = {
  email: string;
  invitation?: string | null;
  name?: string | null;
};

export type SignUpOptionsInput = {
  token: string;
};

export type SignUpOutput = {
  status: string;
};

export type SignUpVerifyInput = {
  credential: RegistrationCredential;
  name?: string | null;
  token: string;
};

export type SignUpVerifyOutput = {
  challenge?: ChallengeView | null;
  organization_id?: string | null;
  session?: SessionView | null;
  status: string;
  user: UserView;
};

export type SlugCheckInput = {
  slug: string;
};

export type SlugCheckOutput = {
  free: boolean;
};

export type StartHandoffInput = {
  code_challenge: string;
};

export type StartHandoffOutput = {
  code: string;
  expires_at: string;
};

export type StartInput = {
  error_redirect_to: string;
  login_hint?: string | null;
  redirect_to: string;
  scopes?: Array<string> | null;
};

export type StartOutput = {
  authorization_url: string;
};

export type StartStepUpInput = {
  error_redirect_to: string;
  redirect_to: string;
};

export type StepUpInput = {
  code?: string | null;
  credential?: AssertionCredential | null;
  method: string;
  password?: string | null;
};

export type TokenInput = {
  audience: string;
};

export type TokenOutput = {
  expires_in: number;
  token: string;
};

export type TotpEnrollment = {
  otpauth_uri: string;
  secret: string;
};

export type TwoFactorStatus = {
  passkey: boolean;
  recovery_codes: number;
  totp?: string | null;
  trusted_devices: Array<DeviceSummary>;
};

export type UserCount = {
  count: number;
};

export type UserDetails = {
  second_factor: boolean;
  user: UserItem;
};

export type UserEntity = {
  displayName: string;
  id: string;
  name: string;
};

export type UserItem = {
  ban?: BanOutput | null;
  created_at: string;
  deleted_at?: string | null;
  email?: string | null;
  email_verified_at?: string | null;
  id: string;
  name?: string | null;
  roles: Array<string>;
};

export type UserList = {
  items: Array<UserItem>;
  next_cursor?: string | null;
};

export type UserOutput = {
  email?: string | null;
  email_verified: boolean;
  id: string;
  image_url?: string | null;
  name?: string | null;
};

export type UserView = {
  email?: string | null;
  email_verified: boolean;
  id: string;
  name?: string | null;
};

export type VerifyChallengeInput = {
  code?: string | null;
  credential?: AssertionCredential | null;
  method: string;
  token?: string | null;
  trust_device?: boolean;
};

export type VerifyEmailInput = {
  password?: string | null;
  token: string;
};

export type VerifyEmailOutput = {
  challenge?: ChallengeView | null;
  organization_id?: string | null;
  session?: SessionView | null;
  status: string;
  user?: UserView | null;
};

export type VerifyInput = {
  credential: RegistrationCredential;
  name?: string | null;
};

export type AdminBanUserInput = {
  id: string;
  expires_at?: string;
  reason: string;
};

export type AdminBanUserOutput = undefined;

export type AdminBanUserCode = "account_disabled" | "conflict" | "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const adminBanUser: Operation<AdminBanUserCode> = {
  id: "admin.ban_user",
  method: "POST",
  path: "/v1/admin/users/{id}/ban",
  query: [],
  body: ["expires_at", "reason"],
  answer: "none",
  codes: ["account_disabled", "conflict", "internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type AdminChangeUserInput = {
  id: string;
  email?: string;
  name?: string | null;
};

export type AdminChangeUserOutput = undefined;

export type AdminChangeUserCode = "account_disabled" | "already_exists" | "conflict" | "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const adminChangeUser: Operation<AdminChangeUserCode> = {
  id: "admin.change_user",
  method: "PATCH",
  path: "/v1/admin/users/{id}",
  query: [],
  body: ["email", "name"],
  answer: "none",
  codes: ["account_disabled", "already_exists", "conflict", "internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: true,
};

export type AdminCountUsersInput = {
  email?: string | null;
  role?: string | null;
  banned?: boolean | null;
  deleted?: boolean | null;
};

export type AdminCountUsersOutput = UserCount;

export type AdminCountUsersCode = "internal" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const adminCountUsers: Operation<AdminCountUsersCode> = {
  id: "admin.count_users",
  method: "GET",
  path: "/v1/admin/users/count",
  query: ["email", "role", "banned", "deleted"],
  body: null,
  answer: "json",
  codes: ["internal", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type AdminCreateUserInput = {
  email: string;
  name?: string;
  roles?: Array<string>;
  send_link?: boolean;
};

export type AdminCreateUserOutput = CreatedUser;

export type AdminCreateUserCode = "account_disabled" | "already_exists" | "conflict" | "hook_unavailable" | "internal" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "sign_up_not_permitted" | "unauthenticated" | "unavailable" | "validation_failed";

const adminCreateUser: Operation<AdminCreateUserCode> = {
  id: "admin.create_user",
  method: "POST",
  path: "/v1/admin/users",
  query: [],
  body: ["email", "name", "roles", "send_link"],
  answer: "json",
  codes: ["account_disabled", "already_exists", "conflict", "hook_unavailable", "internal", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "sign_up_not_permitted", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type AdminDeleteUserInput = {
  id: string;
};

export type AdminDeleteUserOutput = undefined;

export type AdminDeleteUserCode = "account_disabled" | "conflict" | "hook_unavailable" | "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "sign_up_not_permitted" | "unauthenticated" | "unavailable" | "validation_failed";

const adminDeleteUser: Operation<AdminDeleteUserCode> = {
  id: "admin.delete_user",
  method: "DELETE",
  path: "/v1/admin/users/{id}",
  query: [],
  body: null,
  answer: "none",
  codes: ["account_disabled", "conflict", "hook_unavailable", "internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "sign_up_not_permitted", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type AdminGetUserInput = {
  id: string;
};

export type AdminGetUserOutput = UserDetails;

export type AdminGetUserCode = "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const adminGetUser: Operation<AdminGetUserCode> = {
  id: "admin.get_user",
  method: "GET",
  path: "/v1/admin/users/{id}",
  query: [],
  body: null,
  answer: "json",
  codes: ["internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type AdminListUserSessionsInput = {
  id: string;
};

export type AdminListUserSessionsOutput = SessionList;

export type AdminListUserSessionsCode = "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const adminListUserSessions: Operation<AdminListUserSessionsCode> = {
  id: "admin.list_user_sessions",
  method: "GET",
  path: "/v1/admin/users/{id}/sessions",
  query: [],
  body: null,
  answer: "json",
  codes: ["internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type AdminListUsersInput = {
  email?: string | null;
  role?: string | null;
  banned?: boolean | null;
  deleted?: boolean | null;
  limit?: number | null;
  cursor?: string | null;
};

export type AdminListUsersOutput = UserList;

export type AdminListUsersCode = "internal" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const adminListUsers: Operation<AdminListUsersCode> = {
  id: "admin.list_users",
  method: "GET",
  path: "/v1/admin/users",
  query: ["email", "role", "banned", "deleted", "limit", "cursor"],
  body: null,
  answer: "json",
  codes: ["internal", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type AdminPlanOrganizationPurgeInput = {
  id: string;
};

export type AdminPlanOrganizationPurgeOutput = PlanOutput;

export type AdminPlanOrganizationPurgeCode = "account_disabled" | "conflict" | "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const adminPlanOrganizationPurge: Operation<AdminPlanOrganizationPurgeCode> = {
  id: "admin.plan_organization_purge",
  method: "POST",
  path: "/v1/admin/organizations/{id}/purge-plan",
  query: [],
  body: [],
  answer: "json",
  codes: ["account_disabled", "conflict", "internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type AdminPlanUserPurgeInput = {
  id: string;
};

export type AdminPlanUserPurgeOutput = PlanOutput;

export type AdminPlanUserPurgeCode = "account_disabled" | "conflict" | "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const adminPlanUserPurge: Operation<AdminPlanUserPurgeCode> = {
  id: "admin.plan_user_purge",
  method: "POST",
  path: "/v1/admin/users/{id}/purge-plan",
  query: [],
  body: [],
  answer: "json",
  codes: ["account_disabled", "conflict", "internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type AdminPurgeOrganizationInput = {
  id: string;
  made_at: string;
  rows: Array<PlannedTable>;
};

export type AdminPurgeOrganizationOutput = undefined;

export type AdminPurgeOrganizationCode = "account_disabled" | "conflict" | "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const adminPurgeOrganization: Operation<AdminPurgeOrganizationCode> = {
  id: "admin.purge_organization",
  method: "POST",
  path: "/v1/admin/organizations/{id}/purge",
  query: [],
  body: ["made_at", "rows"],
  answer: "none",
  codes: ["account_disabled", "conflict", "internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type AdminPurgeUserInput = {
  id: string;
  made_at: string;
  rows: Array<PlannedTable>;
};

export type AdminPurgeUserOutput = undefined;

export type AdminPurgeUserCode = "account_disabled" | "conflict" | "hook_unavailable" | "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "sign_up_not_permitted" | "unauthenticated" | "unavailable" | "validation_failed";

const adminPurgeUser: Operation<AdminPurgeUserCode> = {
  id: "admin.purge_user",
  method: "POST",
  path: "/v1/admin/users/{id}/purge",
  query: [],
  body: ["made_at", "rows"],
  answer: "none",
  codes: ["account_disabled", "conflict", "hook_unavailable", "internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "sign_up_not_permitted", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type AdminResetFactorsInput = {
  id: string;
};

export type AdminResetFactorsOutput = undefined;

export type AdminResetFactorsCode = "account_disabled" | "conflict" | "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const adminResetFactors: Operation<AdminResetFactorsCode> = {
  id: "admin.reset_factors",
  method: "DELETE",
  path: "/v1/admin/users/{id}/factors",
  query: [],
  body: null,
  answer: "none",
  codes: ["account_disabled", "conflict", "internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type AdminResetPasswordInput = {
  id: string;
};

export type AdminResetPasswordOutput = undefined;

export type AdminResetPasswordCode = "account_disabled" | "conflict" | "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const adminResetPassword: Operation<AdminResetPasswordCode> = {
  id: "admin.reset_password",
  method: "POST",
  path: "/v1/admin/users/{id}/password-reset",
  query: [],
  body: [],
  answer: "none",
  codes: ["account_disabled", "conflict", "internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type AdminRestoreOrganizationInput = {
  id: string;
};

export type AdminRestoreOrganizationOutput = undefined;

export type AdminRestoreOrganizationCode = "account_disabled" | "conflict" | "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const adminRestoreOrganization: Operation<AdminRestoreOrganizationCode> = {
  id: "admin.restore_organization",
  method: "POST",
  path: "/v1/admin/organizations/{id}/restore",
  query: [],
  body: [],
  answer: "none",
  codes: ["account_disabled", "conflict", "internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: true,
};

export type AdminRestoreUserInput = {
  id: string;
};

export type AdminRestoreUserOutput = undefined;

export type AdminRestoreUserCode = "account_disabled" | "conflict" | "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const adminRestoreUser: Operation<AdminRestoreUserCode> = {
  id: "admin.restore_user",
  method: "POST",
  path: "/v1/admin/users/{id}/restore",
  query: [],
  body: [],
  answer: "none",
  codes: ["account_disabled", "conflict", "internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type AdminRevokeUserSessionsInput = {
  id: string;
};

export type AdminRevokeUserSessionsOutput = undefined;

export type AdminRevokeUserSessionsCode = "account_disabled" | "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const adminRevokeUserSessions: Operation<AdminRevokeUserSessionsCode> = {
  id: "admin.revoke_user_sessions",
  method: "DELETE",
  path: "/v1/admin/users/{id}/sessions",
  query: [],
  body: null,
  answer: "none",
  codes: ["account_disabled", "internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: true,
};

export type AdminSetGlobalRolesInput = {
  id: string;
  roles: Array<string>;
};

export type AdminSetGlobalRolesOutput = undefined;

export type AdminSetGlobalRolesCode = "account_disabled" | "conflict" | "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const adminSetGlobalRoles: Operation<AdminSetGlobalRolesCode> = {
  id: "admin.set_global_roles",
  method: "PUT",
  path: "/v1/admin/users/{id}/roles",
  query: [],
  body: ["roles"],
  answer: "none",
  codes: ["account_disabled", "conflict", "internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type AdminUnbanUserInput = {
  id: string;
};

export type AdminUnbanUserOutput = undefined;

export type AdminUnbanUserCode = "account_disabled" | "conflict" | "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const adminUnbanUser: Operation<AdminUnbanUserCode> = {
  id: "admin.unban_user",
  method: "DELETE",
  path: "/v1/admin/users/{id}/ban",
  query: [],
  body: null,
  answer: "none",
  codes: ["account_disabled", "conflict", "internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type ApiKeysChangeInput = {
  id: string;
  expires_at?: string | null;
  name?: string;
  rate_limit?: number | null;
  scopes?: Array<string>;
};

export type ApiKeysChangeOutput = ApiKeyOutput;

export type ApiKeysChangeCode = "conflict" | "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const apiKeysChange: Operation<ApiKeysChangeCode> = {
  id: "api_keys.change",
  method: "PATCH",
  path: "/v1/api-keys/{id}",
  query: [],
  body: ["expires_at", "name", "rate_limit", "scopes"],
  answer: "json",
  codes: ["conflict", "internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type ApiKeysChangeForPrincipalInput = {
  id: string;
  key: string;
  expires_at?: string | null;
  name?: string;
  rate_limit?: number | null;
  scopes?: Array<string>;
};

export type ApiKeysChangeForPrincipalOutput = ApiKeyOutput;

export type ApiKeysChangeForPrincipalCode = "conflict" | "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const apiKeysChangeForPrincipal: Operation<ApiKeysChangeForPrincipalCode> = {
  id: "api_keys.change_for_principal",
  method: "PATCH",
  path: "/v1/principals/{id}/api-keys/{key}",
  query: [],
  body: ["expires_at", "name", "rate_limit", "scopes"],
  answer: "json",
  codes: ["conflict", "internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type ApiKeysCreateInput = {
  expires_at?: string;
  name: string;
  no_expiry?: boolean;
  rate_limit?: number;
  scopes: Array<string>;
};

export type ApiKeysCreateOutput = CreatedKey;

export type ApiKeysCreateCode = "conflict" | "internal" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const apiKeysCreate: Operation<ApiKeysCreateCode> = {
  id: "api_keys.create",
  method: "POST",
  path: "/v1/api-keys",
  query: [],
  body: ["expires_at", "name", "no_expiry", "rate_limit", "scopes"],
  answer: "json",
  codes: ["conflict", "internal", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type ApiKeysCreateForPrincipalInput = {
  id: string;
  expires_at?: string;
  name: string;
  no_expiry?: boolean;
  rate_limit?: number;
  scopes: Array<string>;
};

export type ApiKeysCreateForPrincipalOutput = CreatedKey;

export type ApiKeysCreateForPrincipalCode = "conflict" | "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const apiKeysCreateForPrincipal: Operation<ApiKeysCreateForPrincipalCode> = {
  id: "api_keys.create_for_principal",
  method: "POST",
  path: "/v1/principals/{id}/api-keys",
  query: [],
  body: ["expires_at", "name", "no_expiry", "rate_limit", "scopes"],
  answer: "json",
  codes: ["conflict", "internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type ApiKeysGetInput = {
  id: string;
};

export type ApiKeysGetOutput = ApiKeyOutput;

export type ApiKeysGetCode = "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unauthenticated" | "unavailable" | "validation_failed";

const apiKeysGet: Operation<ApiKeysGetCode> = {
  id: "api_keys.get",
  method: "GET",
  path: "/v1/api-keys/{id}",
  query: [],
  body: null,
  answer: "json",
  codes: ["internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type ApiKeysGetForPrincipalInput = {
  id: string;
  key: string;
};

export type ApiKeysGetForPrincipalOutput = ApiKeyOutput;

export type ApiKeysGetForPrincipalCode = "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unauthenticated" | "unavailable" | "validation_failed";

const apiKeysGetForPrincipal: Operation<ApiKeysGetForPrincipalCode> = {
  id: "api_keys.get_for_principal",
  method: "GET",
  path: "/v1/principals/{id}/api-keys/{key}",
  query: [],
  body: null,
  answer: "json",
  codes: ["internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type ApiKeysIdentityOutput = IdentityOutput;

export type ApiKeysIdentityCode = "internal" | "malformed_request" | "origin_not_allowed" | "rate_limited" | "unauthenticated" | "unavailable" | "validation_failed";

const apiKeysIdentity: Operation<ApiKeysIdentityCode> = {
  id: "api_keys.identity",
  method: "GET",
  path: "/v1/identity",
  query: [],
  body: null,
  answer: "json",
  codes: ["internal", "malformed_request", "origin_not_allowed", "rate_limited", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type ApiKeysListOutput = ApiKeyList;

export type ApiKeysListCode = "internal" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unauthenticated" | "unavailable" | "validation_failed";

const apiKeysList: Operation<ApiKeysListCode> = {
  id: "api_keys.list",
  method: "GET",
  path: "/v1/api-keys",
  query: [],
  body: null,
  answer: "json",
  codes: ["internal", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type ApiKeysListForPrincipalInput = {
  id: string;
};

export type ApiKeysListForPrincipalOutput = ApiKeyList;

export type ApiKeysListForPrincipalCode = "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unauthenticated" | "unavailable" | "validation_failed";

const apiKeysListForPrincipal: Operation<ApiKeysListForPrincipalCode> = {
  id: "api_keys.list_for_principal",
  method: "GET",
  path: "/v1/principals/{id}/api-keys",
  query: [],
  body: null,
  answer: "json",
  codes: ["internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type ApiKeysRevokeInput = {
  id: string;
};

export type ApiKeysRevokeOutput = undefined;

export type ApiKeysRevokeCode = "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const apiKeysRevoke: Operation<ApiKeysRevokeCode> = {
  id: "api_keys.revoke",
  method: "DELETE",
  path: "/v1/api-keys/{id}",
  query: [],
  body: null,
  answer: "none",
  codes: ["internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type ApiKeysRevokeForPrincipalInput = {
  id: string;
  key: string;
};

export type ApiKeysRevokeForPrincipalOutput = undefined;

export type ApiKeysRevokeForPrincipalCode = "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const apiKeysRevokeForPrincipal: Operation<ApiKeysRevokeForPrincipalCode> = {
  id: "api_keys.revoke_for_principal",
  method: "DELETE",
  path: "/v1/principals/{id}/api-keys/{key}",
  query: [],
  body: null,
  answer: "none",
  codes: ["internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type CredentialsCancelEmailChangeOutput = undefined;

export type CredentialsCancelEmailChangeCode = "internal" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unauthenticated" | "unavailable" | "validation_failed";

const credentialsCancelEmailChange: Operation<CredentialsCancelEmailChangeCode> = {
  id: "credentials.cancel_email_change",
  method: "DELETE",
  path: "/v1/email/change",
  query: [],
  body: null,
  answer: "none",
  codes: ["internal", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type CredentialsChangePasswordInput = {
  current_password: string;
  new_password: string;
};

export type CredentialsChangePasswordOutput = {
  session_token: string;
} | undefined;

export type CredentialsChangePasswordCode = "internal" | "invalid_credentials" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const credentialsChangePassword: Operation<CredentialsChangePasswordCode> = {
  id: "credentials.change_password",
  method: "POST",
  path: "/v1/password/change",
  query: [],
  body: ["current_password", "new_password"],
  answer: "json_or_none",
  codes: ["internal", "invalid_credentials", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: true,
  issuesSession: true,
  changesSession: true,
};

export type CredentialsCheckResetInput = {
  token: string;
};

export type CredentialsCheckResetOutput = CheckResetOutput;

export type CredentialsCheckResetCode = "challenge_consumed" | "challenge_expired" | "internal" | "invalid_token" | "malformed_request" | "origin_not_allowed" | "rate_limited" | "unavailable" | "validation_failed";

const credentialsCheckReset: Operation<CredentialsCheckResetCode> = {
  id: "credentials.check_reset",
  method: "POST",
  path: "/v1/password/reset-check",
  query: [],
  body: ["token"],
  answer: "json",
  codes: ["challenge_consumed", "challenge_expired", "internal", "invalid_token", "malformed_request", "origin_not_allowed", "rate_limited", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type CredentialsConfirmEmailChangeInput = {
  token: string;
};

export type CredentialsConfirmEmailChangeOutput = ConfirmEmailChangeOutput;

export type CredentialsConfirmEmailChangeCode = "already_exists" | "challenge_consumed" | "challenge_expired" | "internal" | "invalid_token" | "malformed_request" | "origin_not_allowed" | "rate_limited" | "unavailable" | "validation_failed";

const credentialsConfirmEmailChange: Operation<CredentialsConfirmEmailChangeCode> = {
  id: "credentials.confirm_email_change",
  method: "POST",
  path: "/v1/email/change/confirm",
  query: [],
  body: ["token"],
  answer: "json",
  codes: ["already_exists", "challenge_consumed", "challenge_expired", "internal", "invalid_token", "malformed_request", "origin_not_allowed", "rate_limited", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: true,
};

export type CredentialsRequestEmailChangeInput = {
  email: string;
};

export type CredentialsRequestEmailChangeOutput = RequestEmailChangeOutput;

export type CredentialsRequestEmailChangeCode = "internal" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const credentialsRequestEmailChange: Operation<CredentialsRequestEmailChangeCode> = {
  id: "credentials.request_email_change",
  method: "POST",
  path: "/v1/email/change",
  query: [],
  body: ["email"],
  answer: "json",
  codes: ["internal", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type CredentialsRequestResetInput = {
  email: string;
};

export type CredentialsRequestResetOutput = RequestResetOutput;

export type CredentialsRequestResetCode = "internal" | "malformed_request" | "origin_not_allowed" | "rate_limited" | "unavailable" | "validation_failed";

const credentialsRequestReset: Operation<CredentialsRequestResetCode> = {
  id: "credentials.request_reset",
  method: "POST",
  path: "/v1/password/reset-request",
  query: [],
  body: ["email"],
  answer: "json",
  codes: ["internal", "malformed_request", "origin_not_allowed", "rate_limited", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type CredentialsRequestVerificationInput = {
  email: string;
};

export type CredentialsRequestVerificationOutput = RequestVerificationOutput;

export type CredentialsRequestVerificationCode = "internal" | "malformed_request" | "origin_not_allowed" | "rate_limited" | "unavailable" | "validation_failed";

const credentialsRequestVerification: Operation<CredentialsRequestVerificationCode> = {
  id: "credentials.request_verification",
  method: "POST",
  path: "/v1/email/verification-request",
  query: [],
  body: ["email"],
  answer: "json",
  codes: ["internal", "malformed_request", "origin_not_allowed", "rate_limited", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type CredentialsResetPasswordInput = {
  password: string;
  token: string;
};

export type CredentialsResetPasswordOutput = undefined;

export type CredentialsResetPasswordCode = "challenge_consumed" | "challenge_expired" | "internal" | "invalid_token" | "malformed_request" | "origin_not_allowed" | "rate_limited" | "unavailable" | "validation_failed";

const credentialsResetPassword: Operation<CredentialsResetPasswordCode> = {
  id: "credentials.reset_password",
  method: "POST",
  path: "/v1/password/reset",
  query: [],
  body: ["password", "token"],
  answer: "none",
  codes: ["challenge_consumed", "challenge_expired", "internal", "invalid_token", "malformed_request", "origin_not_allowed", "rate_limited", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: true,
};

export type CredentialsSetPasswordInput = {
  password: string;
};

export type CredentialsSetPasswordOutput = undefined;

export type CredentialsSetPasswordCode = "already_exists" | "internal" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const credentialsSetPassword: Operation<CredentialsSetPasswordCode> = {
  id: "credentials.set_password",
  method: "POST",
  path: "/v1/password/set",
  query: [],
  body: ["password"],
  answer: "none",
  codes: ["already_exists", "internal", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type CredentialsSignInInput = {
  email: string;
  password: string;
  remember_me?: boolean;
};

export type CredentialsSignInOutput = SignInOutput & {
  session_token?: string;
};

export type CredentialsSignInCode = "account_disabled" | "email_not_verified" | "handoff_required" | "hook_unavailable" | "internal" | "invalid_credentials" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "sign_up_not_permitted" | "unavailable" | "validation_failed";

const credentialsSignIn: Operation<CredentialsSignInCode> = {
  id: "credentials.sign_in",
  method: "POST",
  path: "/v1/sign-in/password",
  query: [],
  body: ["email", "password", "remember_me"],
  answer: "json",
  codes: ["account_disabled", "email_not_verified", "handoff_required", "hook_unavailable", "internal", "invalid_credentials", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "sign_up_not_permitted", "unavailable", "validation_failed"],
  selectsTransport: true,
  issuesSession: true,
  changesSession: true,
};

export type CredentialsSignUpInput = {
  email: string;
  invitation?: string;
  name?: string;
};

export type CredentialsSignUpOutput = SignUpOutput;

export type CredentialsSignUpCode = "internal" | "malformed_request" | "origin_not_allowed" | "rate_limited" | "unavailable" | "validation_failed";

const credentialsSignUp: Operation<CredentialsSignUpCode> = {
  id: "credentials.sign_up",
  method: "POST",
  path: "/v1/sign-up/password",
  query: [],
  body: ["email", "invitation", "name"],
  answer: "json",
  codes: ["internal", "malformed_request", "origin_not_allowed", "rate_limited", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type CredentialsVerifyEmailInput = {
  password?: string;
  token: string;
};

export type CredentialsVerifyEmailOutput = VerifyEmailOutput;

export type CredentialsVerifyEmailCode = "account_disabled" | "already_exists" | "challenge_consumed" | "challenge_expired" | "hook_unavailable" | "internal" | "invalid_token" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "sign_up_not_permitted" | "unavailable" | "validation_failed";

const credentialsVerifyEmail: Operation<CredentialsVerifyEmailCode> = {
  id: "credentials.verify_email",
  method: "POST",
  path: "/v1/email/verify",
  query: [],
  body: ["password", "token"],
  answer: "json",
  codes: ["account_disabled", "already_exists", "challenge_consumed", "challenge_expired", "hook_unavailable", "internal", "invalid_token", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "sign_up_not_permitted", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: true,
};

export type KernelChangeUserInput = {
  image_url?: string | null;
  name?: string | null;
};

export type KernelChangeUserOutput = UserOutput;

export type KernelChangeUserCode = "internal" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unauthenticated" | "unavailable" | "validation_failed";

const kernelChangeUser: Operation<KernelChangeUserCode> = {
  id: "kernel.change_user",
  method: "PATCH",
  path: "/v1/user",
  query: [],
  body: ["image_url", "name"],
  answer: "json",
  codes: ["internal", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: true,
};

export type KernelDenySignInInput = {
  id: string;
  token: string;
};

export type KernelDenySignInOutput = undefined;

export type KernelDenySignInCode = "challenge_expired" | "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "rate_limited" | "unavailable" | "validation_failed";

const kernelDenySignIn: Operation<KernelDenySignInCode> = {
  id: "kernel.deny_sign_in",
  method: "POST",
  path: "/v1/challenges/{id}/deny",
  query: [],
  body: ["token"],
  answer: "none",
  codes: ["challenge_expired", "internal", "malformed_request", "not_found", "origin_not_allowed", "rate_limited", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: true,
};

export type KernelGetCapabilitiesOutput = Capabilities;

export type KernelGetCapabilitiesCode = "internal" | "malformed_request" | "origin_not_allowed" | "rate_limited" | "unavailable" | "validation_failed";

const kernelGetCapabilities: Operation<KernelGetCapabilitiesCode> = {
  id: "kernel.get_capabilities",
  method: "GET",
  path: "/v1/config",
  query: [],
  body: null,
  answer: "json",
  codes: ["internal", "malformed_request", "origin_not_allowed", "rate_limited", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type KernelGetHealthOutput = Health;

export type KernelGetHealthCode = "internal" | "malformed_request" | "origin_not_allowed" | "rate_limited" | "unavailable" | "validation_failed";

const kernelGetHealth: Operation<KernelGetHealthCode> = {
  id: "kernel.get_health",
  method: "GET",
  path: "/v1/health",
  query: [],
  body: null,
  answer: "json",
  codes: ["internal", "malformed_request", "origin_not_allowed", "rate_limited", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type KernelGetOpenapiOutput = OpenApiDocument;

export type KernelGetOpenapiCode = "internal" | "malformed_request" | "origin_not_allowed" | "rate_limited" | "unavailable" | "validation_failed";

const kernelGetOpenapi: Operation<KernelGetOpenapiCode> = {
  id: "kernel.get_openapi",
  method: "GET",
  path: "/v1/openapi.json",
  query: [],
  body: null,
  answer: "json",
  codes: ["internal", "malformed_request", "origin_not_allowed", "rate_limited", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type KernelGetSessionOutput = CurrentSession;

export type KernelGetSessionCode = "internal" | "malformed_request" | "origin_not_allowed" | "rate_limited" | "unavailable" | "validation_failed";

const kernelGetSession: Operation<KernelGetSessionCode> = {
  id: "kernel.get_session",
  method: "GET",
  path: "/v1/session",
  query: [],
  body: null,
  answer: "json",
  codes: ["internal", "malformed_request", "origin_not_allowed", "rate_limited", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type KernelGetSignInMethodsOutput = SignInMethods;

export type KernelGetSignInMethodsCode = "internal" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unauthenticated" | "unavailable" | "validation_failed";

const kernelGetSignInMethods: Operation<KernelGetSignInMethodsCode> = {
  id: "kernel.get_sign_in_methods",
  method: "GET",
  path: "/v1/user/sign-in-methods",
  query: [],
  body: null,
  answer: "json",
  codes: ["internal", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type KernelGetUserOutput = UserOutput;

export type KernelGetUserCode = "internal" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unauthenticated" | "unavailable" | "validation_failed";

const kernelGetUser: Operation<KernelGetUserCode> = {
  id: "kernel.get_user",
  method: "GET",
  path: "/v1/user",
  query: [],
  body: null,
  answer: "json",
  codes: ["internal", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type KernelListDevicesOutput = DeviceList;

export type KernelListDevicesCode = "internal" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unauthenticated" | "unavailable" | "validation_failed";

const kernelListDevices: Operation<KernelListDevicesCode> = {
  id: "kernel.list_devices",
  method: "GET",
  path: "/v1/devices",
  query: [],
  body: null,
  answer: "json",
  codes: ["internal", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type KernelListSessionsOutput = SessionList;

export type KernelListSessionsCode = "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const kernelListSessions: Operation<KernelListSessionsCode> = {
  id: "kernel.list_sessions",
  method: "GET",
  path: "/v1/sessions",
  query: [],
  body: null,
  answer: "json",
  codes: ["internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type KernelReauthenticateInput = {
  code?: string;
  credential?: AssertionCredential;
  method: string;
  password?: string;
};

export type KernelReauthenticateOutput = CurrentSession & {
  session_token?: string;
};

export type KernelReauthenticateCode = "account_disabled" | "internal" | "invalid_credentials" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unauthenticated" | "unavailable" | "validation_failed";

const kernelReauthenticate: Operation<KernelReauthenticateCode> = {
  id: "kernel.reauthenticate",
  method: "POST",
  path: "/v1/reauthenticate",
  query: [],
  body: ["code", "credential", "method", "password"],
  answer: "json",
  codes: ["account_disabled", "internal", "invalid_credentials", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: true,
  issuesSession: true,
  changesSession: true,
};

export type KernelRevokeDeviceInput = {
  id: string;
};

export type KernelRevokeDeviceOutput = undefined;

export type KernelRevokeDeviceCode = "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const kernelRevokeDevice: Operation<KernelRevokeDeviceCode> = {
  id: "kernel.revoke_device",
  method: "DELETE",
  path: "/v1/devices/{id}",
  query: [],
  body: null,
  answer: "none",
  codes: ["internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type KernelRevokeSessionInput = {
  id: string;
};

export type KernelRevokeSessionOutput = undefined;

export type KernelRevokeSessionCode = "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const kernelRevokeSession: Operation<KernelRevokeSessionCode> = {
  id: "kernel.revoke_session",
  method: "DELETE",
  path: "/v1/sessions/{id}",
  query: [],
  body: null,
  answer: "none",
  codes: ["internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: true,
};

export type KernelRevokeSessionsInput = {
  keep_current?: boolean;
};

export type KernelRevokeSessionsOutput = undefined;

export type KernelRevokeSessionsCode = "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const kernelRevokeSessions: Operation<KernelRevokeSessionsCode> = {
  id: "kernel.revoke_sessions",
  method: "POST",
  path: "/v1/sessions/revoke",
  query: [],
  body: ["keep_current"],
  answer: "none",
  codes: ["internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: true,
};

export type KernelSignOutOutput = undefined;

export type KernelSignOutCode = "internal" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unauthenticated" | "unavailable" | "validation_failed";

const kernelSignOut: Operation<KernelSignOutCode> = {
  id: "kernel.sign_out",
  method: "DELETE",
  path: "/v1/session",
  query: [],
  body: null,
  answer: "none",
  codes: ["internal", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: true,
};

export type KernelVerifyChallengeInput = {
  id: string;
  code?: string;
  credential?: AssertionCredential;
  method: string;
  token?: string;
  trust_device?: boolean;
};

export type KernelVerifyChallengeOutput = SignInOutput & {
  session_token?: string;
};

export type KernelVerifyChallengeCode = "account_disabled" | "challenge_consumed" | "challenge_expired" | "handoff_required" | "hook_unavailable" | "internal" | "invalid_credentials" | "invalid_token" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "sign_up_not_permitted" | "unavailable" | "validation_failed" | "wrong_browser";

const kernelVerifyChallenge: Operation<KernelVerifyChallengeCode> = {
  id: "kernel.verify_challenge",
  method: "POST",
  path: "/v1/challenges/{id}/verify",
  query: [],
  body: ["code", "credential", "method", "token", "trust_device"],
  answer: "json",
  codes: ["account_disabled", "challenge_consumed", "challenge_expired", "handoff_required", "hook_unavailable", "internal", "invalid_credentials", "invalid_token", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "sign_up_not_permitted", "unavailable", "validation_failed", "wrong_browser"],
  selectsTransport: true,
  issuesSession: true,
  changesSession: true,
};

export type OauthClientIdTokenOptionsInput = {
  provider: string;
};

export type OauthClientIdTokenOptionsOutput = IdTokenOptionsOutput;

export type OauthClientIdTokenOptionsCode = "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "rate_limited" | "unavailable" | "validation_failed";

const oauthClientIdTokenOptions: Operation<OauthClientIdTokenOptionsCode> = {
  id: "oauth_client.id_token_options",
  method: "POST",
  path: "/v1/sign-in/oauth/{provider}/id-token/options",
  query: [],
  body: [],
  answer: "json",
  codes: ["internal", "malformed_request", "not_found", "origin_not_allowed", "rate_limited", "unavailable", "validation_failed"],
  selectsTransport: true,
  issuesSession: false,
  changesSession: false,
};

export type OauthClientIdTokenSignInInput = {
  provider: string;
  id_token: string;
  nonce: string;
};

export type OauthClientIdTokenSignInOutput = SignInOutput & {
  session_token?: string;
};

export type OauthClientIdTokenSignInCode = "account_disabled" | "account_link_required" | "email_not_verified" | "email_required" | "handoff_required" | "hook_unavailable" | "internal" | "invalid_credentials" | "invalid_token" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "sign_up_not_permitted" | "unavailable" | "validation_failed" | "wrong_browser";

const oauthClientIdTokenSignIn: Operation<OauthClientIdTokenSignInCode> = {
  id: "oauth_client.id_token_sign_in",
  method: "POST",
  path: "/v1/sign-in/oauth/{provider}/id-token",
  query: [],
  body: ["id_token", "nonce"],
  answer: "json",
  codes: ["account_disabled", "account_link_required", "email_not_verified", "email_required", "handoff_required", "hook_unavailable", "internal", "invalid_credentials", "invalid_token", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "sign_up_not_permitted", "unavailable", "validation_failed", "wrong_browser"],
  selectsTransport: true,
  issuesSession: true,
  changesSession: true,
};

export type OauthClientLinkIdentityInput = {
  provider: string;
  error_redirect_to: string;
  login_hint?: string;
  redirect_to: string;
  scopes?: Array<string>;
};

export type OauthClientLinkIdentityOutput = StartOutput;

export type OauthClientLinkIdentityCode = "handoff_required" | "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const oauthClientLinkIdentity: Operation<OauthClientLinkIdentityCode> = {
  id: "oauth_client.link_identity",
  method: "POST",
  path: "/v1/user/identities/{provider}/link",
  query: [],
  body: ["error_redirect_to", "login_hint", "redirect_to", "scopes"],
  answer: "json",
  codes: ["handoff_required", "internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type OauthClientListIdentitiesOutput = IdentityList;

export type OauthClientListIdentitiesCode = "internal" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unauthenticated" | "unavailable" | "validation_failed";

const oauthClientListIdentities: Operation<OauthClientListIdentitiesCode> = {
  id: "oauth_client.list_identities",
  method: "GET",
  path: "/v1/user/identities",
  query: [],
  body: null,
  answer: "json",
  codes: ["internal", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type OauthClientStartSignInInput = {
  provider: string;
  error_redirect_to: string;
  login_hint?: string;
  redirect_to: string;
  scopes?: Array<string>;
};

export type OauthClientStartSignInOutput = StartOutput;

export type OauthClientStartSignInCode = "handoff_required" | "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "rate_limited" | "unavailable" | "validation_failed";

const oauthClientStartSignIn: Operation<OauthClientStartSignInCode> = {
  id: "oauth_client.start_sign_in",
  method: "POST",
  path: "/v1/sign-in/oauth/{provider}",
  query: [],
  body: ["error_redirect_to", "login_hint", "redirect_to", "scopes"],
  answer: "json",
  codes: ["handoff_required", "internal", "malformed_request", "not_found", "origin_not_allowed", "rate_limited", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type OauthClientStartStepUpInput = {
  provider: string;
  error_redirect_to: string;
  redirect_to: string;
};

export type OauthClientStartStepUpOutput = StartOutput;

export type OauthClientStartStepUpCode = "handoff_required" | "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const oauthClientStartStepUp: Operation<OauthClientStartStepUpCode> = {
  id: "oauth_client.start_step_up",
  method: "POST",
  path: "/v1/reauthenticate/oauth/{provider}",
  query: [],
  body: ["error_redirect_to", "redirect_to"],
  answer: "json",
  codes: ["handoff_required", "internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type OauthClientUnlinkIdentityInput = {
  id: string;
};

export type OauthClientUnlinkIdentityOutput = undefined;

export type OauthClientUnlinkIdentityCode = "internal" | "last_sign_in_method" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const oauthClientUnlinkIdentity: Operation<OauthClientUnlinkIdentityCode> = {
  id: "oauth_client.unlink_identity",
  method: "DELETE",
  path: "/v1/user/identities/{id}",
  query: [],
  body: null,
  answer: "none",
  codes: ["internal", "last_sign_in_method", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type OauthProviderChangeClientInput = {
  id: string;
  consent_policy?: string;
  grant_types?: Array<string>;
  name?: string;
  post_logout_redirect_uris?: Array<string>;
  redirect_uris?: Array<string>;
  resources?: Array<string>;
  scopes?: Array<string>;
  subject_type?: string;
  token_endpoint_auth_method?: string;
  token_format?: string | null;
  token_lifetime?: number | null;
};

export type OauthProviderChangeClientOutput = ClientOutput;

export type OauthProviderChangeClientCode = "conflict" | "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const oauthProviderChangeClient: Operation<OauthProviderChangeClientCode> = {
  id: "oauth_provider.change_client",
  method: "PATCH",
  path: "/v1/oauth/clients/{id}",
  query: [],
  body: ["consent_policy", "grant_types", "name", "post_logout_redirect_uris", "redirect_uris", "resources", "scopes", "subject_type", "token_endpoint_auth_method", "token_format", "token_lifetime"],
  answer: "json",
  codes: ["conflict", "internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type OauthProviderChangeResourceInput = {
  id: string;
  identifier?: string;
  name?: string;
  scopes?: Array<string>;
  token_format?: string;
  token_lifetime?: number | null;
};

export type OauthProviderChangeResourceOutput = ResourceOutput;

export type OauthProviderChangeResourceCode = "conflict" | "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const oauthProviderChangeResource: Operation<OauthProviderChangeResourceCode> = {
  id: "oauth_provider.change_resource",
  method: "PATCH",
  path: "/v1/admin/oauth/resources/{id}",
  query: [],
  body: ["identifier", "name", "scopes", "token_format", "token_lifetime"],
  answer: "json",
  codes: ["conflict", "internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type OauthProviderConfirmLogoutRequestInput = {
  id: string;
};

export type OauthProviderConfirmLogoutRequestOutput = LogoutOutput;

export type OauthProviderConfirmLogoutRequestCode = "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unavailable" | "validation_failed";

const oauthProviderConfirmLogoutRequest: Operation<OauthProviderConfirmLogoutRequestCode> = {
  id: "oauth_provider.confirm_logout_request",
  method: "POST",
  path: "/v1/oauth/logout-requests/{id}/confirm",
  query: [],
  body: [],
  answer: "json",
  codes: ["internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: true,
};

export type OauthProviderContinueRequestInput = {
  id: string;
};

export type OauthProviderContinueRequestOutput = InteractionOutput;

export type OauthProviderContinueRequestCode = "conflict" | "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unavailable" | "validation_failed";

const oauthProviderContinueRequest: Operation<OauthProviderContinueRequestCode> = {
  id: "oauth_provider.continue_request",
  method: "POST",
  path: "/v1/oauth/requests/{id}/continue",
  query: [],
  body: [],
  answer: "json",
  codes: ["conflict", "internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type OauthProviderCreateClientInput = {
  consent_policy?: string;
  grant_types: Array<string>;
  name: string;
  post_logout_redirect_uris?: Array<string>;
  redirect_uris?: Array<string>;
  resources?: Array<string>;
  scopes?: Array<string>;
  subject_type?: string;
  token_endpoint_auth_method: string;
  token_format?: string;
  token_lifetime?: number;
};

export type OauthProviderCreateClientOutput = CreatedClient;

export type OauthProviderCreateClientCode = "internal" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const oauthProviderCreateClient: Operation<OauthProviderCreateClientCode> = {
  id: "oauth_provider.create_client",
  method: "POST",
  path: "/v1/oauth/clients",
  query: [],
  body: ["consent_policy", "grant_types", "name", "post_logout_redirect_uris", "redirect_uris", "resources", "scopes", "subject_type", "token_endpoint_auth_method", "token_format", "token_lifetime"],
  answer: "json",
  codes: ["internal", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type OauthProviderCreateResourceInput = {
  identifier: string;
  name: string;
  scopes?: Array<string>;
  token_format?: string;
  token_lifetime?: number;
};

export type OauthProviderCreateResourceOutput = ResourceOutput;

export type OauthProviderCreateResourceCode = "already_exists" | "internal" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const oauthProviderCreateResource: Operation<OauthProviderCreateResourceCode> = {
  id: "oauth_provider.create_resource",
  method: "POST",
  path: "/v1/admin/oauth/resources",
  query: [],
  body: ["identifier", "name", "scopes", "token_format", "token_lifetime"],
  answer: "json",
  codes: ["already_exists", "internal", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type OauthProviderDecideRequestInput = {
  id: string;
  approve: boolean;
};

export type OauthProviderDecideRequestOutput = InteractionOutput;

export type OauthProviderDecideRequestCode = "conflict" | "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unavailable" | "validation_failed";

const oauthProviderDecideRequest: Operation<OauthProviderDecideRequestCode> = {
  id: "oauth_provider.decide_request",
  method: "POST",
  path: "/v1/oauth/requests/{id}/decision",
  query: [],
  body: ["approve"],
  answer: "json",
  codes: ["conflict", "internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type OauthProviderDeleteClientInput = {
  id: string;
};

export type OauthProviderDeleteClientOutput = undefined;

export type OauthProviderDeleteClientCode = "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const oauthProviderDeleteClient: Operation<OauthProviderDeleteClientCode> = {
  id: "oauth_provider.delete_client",
  method: "DELETE",
  path: "/v1/oauth/clients/{id}",
  query: [],
  body: null,
  answer: "none",
  codes: ["internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type OauthProviderDeleteConsentInput = {
  id: string;
};

export type OauthProviderDeleteConsentOutput = undefined;

export type OauthProviderDeleteConsentCode = "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unauthenticated" | "unavailable" | "validation_failed";

const oauthProviderDeleteConsent: Operation<OauthProviderDeleteConsentCode> = {
  id: "oauth_provider.delete_consent",
  method: "DELETE",
  path: "/v1/oauth/consents/{id}",
  query: [],
  body: null,
  answer: "none",
  codes: ["internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type OauthProviderDeleteResourceInput = {
  id: string;
};

export type OauthProviderDeleteResourceOutput = undefined;

export type OauthProviderDeleteResourceCode = "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const oauthProviderDeleteResource: Operation<OauthProviderDeleteResourceCode> = {
  id: "oauth_provider.delete_resource",
  method: "DELETE",
  path: "/v1/admin/oauth/resources/{id}",
  query: [],
  body: null,
  answer: "none",
  codes: ["internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type OauthProviderGetClientInput = {
  id: string;
};

export type OauthProviderGetClientOutput = ClientOutput;

export type OauthProviderGetClientCode = "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const oauthProviderGetClient: Operation<OauthProviderGetClientCode> = {
  id: "oauth_provider.get_client",
  method: "GET",
  path: "/v1/oauth/clients/{id}",
  query: [],
  body: null,
  answer: "json",
  codes: ["internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type OauthProviderGetLogoutRequestInput = {
  id: string;
};

export type OauthProviderGetLogoutRequestOutput = LogoutRequestOutput;

export type OauthProviderGetLogoutRequestCode = "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unavailable" | "validation_failed";

const oauthProviderGetLogoutRequest: Operation<OauthProviderGetLogoutRequestCode> = {
  id: "oauth_provider.get_logout_request",
  method: "GET",
  path: "/v1/oauth/logout-requests/{id}",
  query: [],
  body: null,
  answer: "json",
  codes: ["internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type OauthProviderGetRequestInput = {
  id: string;
};

export type OauthProviderGetRequestOutput = RequestOutput;

export type OauthProviderGetRequestCode = "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unavailable" | "validation_failed";

const oauthProviderGetRequest: Operation<OauthProviderGetRequestCode> = {
  id: "oauth_provider.get_request",
  method: "GET",
  path: "/v1/oauth/requests/{id}",
  query: [],
  body: null,
  answer: "json",
  codes: ["internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type OauthProviderGetResourceInput = {
  id: string;
};

export type OauthProviderGetResourceOutput = ResourceOutput;

export type OauthProviderGetResourceCode = "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const oauthProviderGetResource: Operation<OauthProviderGetResourceCode> = {
  id: "oauth_provider.get_resource",
  method: "GET",
  path: "/v1/admin/oauth/resources/{id}",
  query: [],
  body: null,
  answer: "json",
  codes: ["internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type OauthProviderListClientsInput = {
  limit?: number | null;
  cursor?: string | null;
};

export type OauthProviderListClientsOutput = ClientList;

export type OauthProviderListClientsCode = "internal" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const oauthProviderListClients: Operation<OauthProviderListClientsCode> = {
  id: "oauth_provider.list_clients",
  method: "GET",
  path: "/v1/oauth/clients",
  query: ["limit", "cursor"],
  body: null,
  answer: "json",
  codes: ["internal", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type OauthProviderListConsentsInput = {
  limit?: number | null;
  cursor?: string | null;
};

export type OauthProviderListConsentsOutput = ConsentList;

export type OauthProviderListConsentsCode = "internal" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unauthenticated" | "unavailable" | "validation_failed";

const oauthProviderListConsents: Operation<OauthProviderListConsentsCode> = {
  id: "oauth_provider.list_consents",
  method: "GET",
  path: "/v1/oauth/consents",
  query: ["limit", "cursor"],
  body: null,
  answer: "json",
  codes: ["internal", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type OauthProviderListResourcesInput = {
  limit?: number | null;
  cursor?: string | null;
};

export type OauthProviderListResourcesOutput = ResourceList;

export type OauthProviderListResourcesCode = "internal" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const oauthProviderListResources: Operation<OauthProviderListResourcesCode> = {
  id: "oauth_provider.list_resources",
  method: "GET",
  path: "/v1/admin/oauth/resources",
  query: ["limit", "cursor"],
  body: null,
  answer: "json",
  codes: ["internal", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type OauthProviderRotateClientSecretInput = {
  id: string;
};

export type OauthProviderRotateClientSecretOutput = RotatedSecret;

export type OauthProviderRotateClientSecretCode = "conflict" | "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const oauthProviderRotateClientSecret: Operation<OauthProviderRotateClientSecretCode> = {
  id: "oauth_provider.rotate_client_secret",
  method: "POST",
  path: "/v1/oauth/clients/{id}/rotate-secret",
  query: [],
  body: [],
  answer: "json",
  codes: ["conflict", "internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type OrganizationsAcceptInvitationInput = {
  id?: string;
  token?: string;
};

export type OrganizationsAcceptInvitationOutput = OrganizationOutput;

export type OrganizationsAcceptInvitationCode = "already_exists" | "conflict" | "email_not_verified" | "internal" | "invalid_token" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unauthenticated" | "unavailable" | "validation_failed";

const organizationsAcceptInvitation: Operation<OrganizationsAcceptInvitationCode> = {
  id: "organizations.accept_invitation",
  method: "POST",
  path: "/v1/invitations/accept",
  query: [],
  body: ["id", "token"],
  answer: "json",
  codes: ["already_exists", "conflict", "email_not_verified", "internal", "invalid_token", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: true,
};

export type OrganizationsCancelInvitationInput = {
  org: string;
  id: string;
};

export type OrganizationsCancelInvitationOutput = undefined;

export type OrganizationsCancelInvitationCode = "conflict" | "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unauthenticated" | "unavailable" | "validation_failed";

const organizationsCancelInvitation: Operation<OrganizationsCancelInvitationCode> = {
  id: "organizations.cancel_invitation",
  method: "DELETE",
  path: "/v1/organizations/{org}/invitations/{id}",
  query: [],
  body: null,
  answer: "none",
  codes: ["conflict", "internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type OrganizationsChangeInput = {
  org: string;
  logo_url?: string | null;
  name?: string;
  slug?: string;
};

export type OrganizationsChangeOutput = OrganizationOutput;

export type OrganizationsChangeCode = "already_exists" | "conflict" | "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unauthenticated" | "unavailable" | "validation_failed";

const organizationsChange: Operation<OrganizationsChangeCode> = {
  id: "organizations.change",
  method: "PATCH",
  path: "/v1/organizations/{org}",
  query: [],
  body: ["logo_url", "name", "slug"],
  answer: "json",
  codes: ["already_exists", "conflict", "internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type OrganizationsChangeMemberInput = {
  org: string;
  user: string;
  roles: Array<string>;
};

export type OrganizationsChangeMemberOutput = MemberOutput;

export type OrganizationsChangeMemberCode = "conflict" | "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const organizationsChangeMember: Operation<OrganizationsChangeMemberCode> = {
  id: "organizations.change_member",
  method: "PATCH",
  path: "/v1/organizations/{org}/members/{user}",
  query: [],
  body: ["roles"],
  answer: "json",
  codes: ["conflict", "internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type OrganizationsCheckPermissionsInput = {
  org: string;
  permissions: Array<string>;
};

export type OrganizationsCheckPermissionsOutput = PermissionsOutput;

export type OrganizationsCheckPermissionsCode = "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unauthenticated" | "unavailable" | "validation_failed";

const organizationsCheckPermissions: Operation<OrganizationsCheckPermissionsCode> = {
  id: "organizations.check_permissions",
  method: "POST",
  path: "/v1/organizations/{org}/permissions/check",
  query: [],
  body: ["permissions"],
  answer: "json",
  codes: ["internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type OrganizationsCheckSlugInput = {
  slug: string;
};

export type OrganizationsCheckSlugOutput = SlugCheckOutput;

export type OrganizationsCheckSlugCode = "internal" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unauthenticated" | "unavailable" | "validation_failed";

const organizationsCheckSlug: Operation<OrganizationsCheckSlugCode> = {
  id: "organizations.check_slug",
  method: "POST",
  path: "/v1/organizations/slug-check",
  query: [],
  body: ["slug"],
  answer: "json",
  codes: ["internal", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type OrganizationsCountMembersInput = {
  org: string;
};

export type OrganizationsCountMembersOutput = MemberCount;

export type OrganizationsCountMembersCode = "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unauthenticated" | "unavailable" | "validation_failed";

const organizationsCountMembers: Operation<OrganizationsCountMembersCode> = {
  id: "organizations.count_members",
  method: "GET",
  path: "/v1/organizations/{org}/members/count",
  query: [],
  body: null,
  answer: "json",
  codes: ["internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type OrganizationsCreateInput = {
  logo_url?: string;
  name: string;
  slug: string;
};

export type OrganizationsCreateOutput = OrganizationOutput;

export type OrganizationsCreateCode = "already_exists" | "conflict" | "email_not_verified" | "internal" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unauthenticated" | "unavailable" | "validation_failed";

const organizationsCreate: Operation<OrganizationsCreateCode> = {
  id: "organizations.create",
  method: "POST",
  path: "/v1/organizations",
  query: [],
  body: ["logo_url", "name", "slug"],
  answer: "json",
  codes: ["already_exists", "conflict", "email_not_verified", "internal", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type OrganizationsCreateInvitationInput = {
  org: string;
  email: string;
  roles: Array<string>;
};

export type OrganizationsCreateInvitationOutput = InvitationOutput;

export type OrganizationsCreateInvitationCode = "already_exists" | "conflict" | "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const organizationsCreateInvitation: Operation<OrganizationsCreateInvitationCode> = {
  id: "organizations.create_invitation",
  method: "POST",
  path: "/v1/organizations/{org}/invitations",
  query: [],
  body: ["email", "roles"],
  answer: "json",
  codes: ["already_exists", "conflict", "internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type OrganizationsDeleteInput = {
  org: string;
};

export type OrganizationsDeleteOutput = undefined;

export type OrganizationsDeleteCode = "conflict" | "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const organizationsDelete: Operation<OrganizationsDeleteCode> = {
  id: "organizations.delete",
  method: "DELETE",
  path: "/v1/organizations/{org}",
  query: [],
  body: null,
  answer: "none",
  codes: ["conflict", "internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: true,
};

export type OrganizationsGetInput = {
  org: string;
};

export type OrganizationsGetOutput = OrganizationOutput;

export type OrganizationsGetCode = "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unauthenticated" | "unavailable" | "validation_failed";

const organizationsGet: Operation<OrganizationsGetCode> = {
  id: "organizations.get",
  method: "GET",
  path: "/v1/organizations/{org}",
  query: [],
  body: null,
  answer: "json",
  codes: ["internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type OrganizationsGetInvitationInput = {
  org: string;
  id: string;
};

export type OrganizationsGetInvitationOutput = InvitationOutput;

export type OrganizationsGetInvitationCode = "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unauthenticated" | "unavailable" | "validation_failed";

const organizationsGetInvitation: Operation<OrganizationsGetInvitationCode> = {
  id: "organizations.get_invitation",
  method: "GET",
  path: "/v1/organizations/{org}/invitations/{id}",
  query: [],
  body: null,
  answer: "json",
  codes: ["internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type OrganizationsGetMemberInput = {
  org: string;
  user: string;
};

export type OrganizationsGetMemberOutput = MemberOutput;

export type OrganizationsGetMemberCode = "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unauthenticated" | "unavailable" | "validation_failed";

const organizationsGetMember: Operation<OrganizationsGetMemberCode> = {
  id: "organizations.get_member",
  method: "GET",
  path: "/v1/organizations/{org}/members/{user}",
  query: [],
  body: null,
  answer: "json",
  codes: ["internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type OrganizationsLeaveInput = {
  org: string;
};

export type OrganizationsLeaveOutput = undefined;

export type OrganizationsLeaveCode = "conflict" | "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const organizationsLeave: Operation<OrganizationsLeaveCode> = {
  id: "organizations.leave",
  method: "POST",
  path: "/v1/organizations/{org}/leave",
  query: [],
  body: [],
  answer: "none",
  codes: ["conflict", "internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: true,
};

export type OrganizationsListInput = {
  limit?: number | null;
  cursor?: string | null;
};

export type OrganizationsListOutput = OrganizationList;

export type OrganizationsListCode = "internal" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unauthenticated" | "unavailable" | "validation_failed";

const organizationsList: Operation<OrganizationsListCode> = {
  id: "organizations.list",
  method: "GET",
  path: "/v1/organizations",
  query: ["limit", "cursor"],
  body: null,
  answer: "json",
  codes: ["internal", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type OrganizationsListInvitationsInput = {
  org: string;
  limit?: number | null;
  cursor?: string | null;
};

export type OrganizationsListInvitationsOutput = InvitationList;

export type OrganizationsListInvitationsCode = "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unauthenticated" | "unavailable" | "validation_failed";

const organizationsListInvitations: Operation<OrganizationsListInvitationsCode> = {
  id: "organizations.list_invitations",
  method: "GET",
  path: "/v1/organizations/{org}/invitations",
  query: ["limit", "cursor"],
  body: null,
  answer: "json",
  codes: ["internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type OrganizationsListMembersInput = {
  org: string;
  limit?: number | null;
  cursor?: string | null;
};

export type OrganizationsListMembersOutput = MemberList;

export type OrganizationsListMembersCode = "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unauthenticated" | "unavailable" | "validation_failed";

const organizationsListMembers: Operation<OrganizationsListMembersCode> = {
  id: "organizations.list_members",
  method: "GET",
  path: "/v1/organizations/{org}/members",
  query: ["limit", "cursor"],
  body: null,
  answer: "json",
  codes: ["internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type OrganizationsListReceivedInvitationsInput = {
  limit?: number | null;
  cursor?: string | null;
};

export type OrganizationsListReceivedInvitationsOutput = ReceivedInvitationList;

export type OrganizationsListReceivedInvitationsCode = "internal" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unauthenticated" | "unavailable" | "validation_failed";

const organizationsListReceivedInvitations: Operation<OrganizationsListReceivedInvitationsCode> = {
  id: "organizations.list_received_invitations",
  method: "GET",
  path: "/v1/invitations",
  query: ["limit", "cursor"],
  body: null,
  answer: "json",
  codes: ["internal", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type OrganizationsPreferInput = {
  organization_id: string;
};

export type OrganizationsPreferOutput = undefined;

export type OrganizationsPreferCode = "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unauthenticated" | "unavailable" | "validation_failed";

const organizationsPrefer: Operation<OrganizationsPreferCode> = {
  id: "organizations.prefer",
  method: "PUT",
  path: "/v1/session/organization",
  query: [],
  body: ["organization_id"],
  answer: "none",
  codes: ["internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: true,
};

export type OrganizationsPreferNoneOutput = undefined;

export type OrganizationsPreferNoneCode = "internal" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unauthenticated" | "unavailable" | "validation_failed";

const organizationsPreferNone: Operation<OrganizationsPreferNoneCode> = {
  id: "organizations.prefer_none",
  method: "DELETE",
  path: "/v1/session/organization",
  query: [],
  body: null,
  answer: "none",
  codes: ["internal", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: true,
};

export type OrganizationsRejectInvitationInput = {
  id?: string;
  token?: string;
};

export type OrganizationsRejectInvitationOutput = undefined;

export type OrganizationsRejectInvitationCode = "email_not_verified" | "internal" | "invalid_token" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unauthenticated" | "unavailable" | "validation_failed";

const organizationsRejectInvitation: Operation<OrganizationsRejectInvitationCode> = {
  id: "organizations.reject_invitation",
  method: "POST",
  path: "/v1/invitations/reject",
  query: [],
  body: ["id", "token"],
  answer: "none",
  codes: ["email_not_verified", "internal", "invalid_token", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type OrganizationsRemoveMemberInput = {
  org: string;
  user: string;
};

export type OrganizationsRemoveMemberOutput = undefined;

export type OrganizationsRemoveMemberCode = "conflict" | "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const organizationsRemoveMember: Operation<OrganizationsRemoveMemberCode> = {
  id: "organizations.remove_member",
  method: "DELETE",
  path: "/v1/organizations/{org}/members/{user}",
  query: [],
  body: null,
  answer: "none",
  codes: ["conflict", "internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: true,
};

export type PasskeysDeleteInput = {
  id: string;
};

export type PasskeysDeleteOutput = undefined;

export type PasskeysDeleteCode = "internal" | "last_sign_in_method" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const passkeysDelete: Operation<PasskeysDeleteCode> = {
  id: "passkeys.delete",
  method: "DELETE",
  path: "/v1/passkeys/{id}",
  query: [],
  body: null,
  answer: "none",
  codes: ["internal", "last_sign_in_method", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type PasskeysFactorOptionsInput = {
  id: string;
};

export type PasskeysFactorOptionsOutput = RequestOptions;

export type PasskeysFactorOptionsCode = "challenge_consumed" | "challenge_expired" | "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "rate_limited" | "unavailable" | "validation_failed";

const passkeysFactorOptions: Operation<PasskeysFactorOptionsCode> = {
  id: "passkeys.factor_options",
  method: "POST",
  path: "/v1/challenges/{id}/passkey-options",
  query: [],
  body: [],
  answer: "json",
  codes: ["challenge_consumed", "challenge_expired", "internal", "malformed_request", "not_found", "origin_not_allowed", "rate_limited", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type PasskeysListOutput = PasskeyList;

export type PasskeysListCode = "internal" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unauthenticated" | "unavailable" | "validation_failed";

const passkeysList: Operation<PasskeysListCode> = {
  id: "passkeys.list",
  method: "GET",
  path: "/v1/passkeys",
  query: [],
  body: null,
  answer: "json",
  codes: ["internal", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type PasskeysRegistrationOptionsOutput = CreationOptions;

export type PasskeysRegistrationOptionsCode = "conflict" | "internal" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const passkeysRegistrationOptions: Operation<PasskeysRegistrationOptionsCode> = {
  id: "passkeys.registration_options",
  method: "POST",
  path: "/v1/passkeys/registration/options",
  query: [],
  body: [],
  answer: "json",
  codes: ["conflict", "internal", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type PasskeysRegistrationVerifyInput = {
  credential: RegistrationCredential;
  name?: string;
};

export type PasskeysRegistrationVerifyOutput = PasskeyOutput;

export type PasskeysRegistrationVerifyCode = "already_exists" | "conflict" | "internal" | "invalid_token" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const passkeysRegistrationVerify: Operation<PasskeysRegistrationVerifyCode> = {
  id: "passkeys.registration_verify",
  method: "POST",
  path: "/v1/passkeys/registration/verify",
  query: [],
  body: ["credential", "name"],
  answer: "json",
  codes: ["already_exists", "conflict", "internal", "invalid_token", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type PasskeysRenameInput = {
  id: string;
  name: string;
};

export type PasskeysRenameOutput = PasskeyOutput;

export type PasskeysRenameCode = "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unauthenticated" | "unavailable" | "validation_failed";

const passkeysRename: Operation<PasskeysRenameCode> = {
  id: "passkeys.rename",
  method: "PATCH",
  path: "/v1/passkeys/{id}",
  query: [],
  body: ["name"],
  answer: "json",
  codes: ["internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type PasskeysSignInOptionsOutput = RequestOptions;

export type PasskeysSignInOptionsCode = "internal" | "malformed_request" | "origin_not_allowed" | "rate_limited" | "unavailable" | "validation_failed";

const passkeysSignInOptions: Operation<PasskeysSignInOptionsCode> = {
  id: "passkeys.sign_in_options",
  method: "POST",
  path: "/v1/sign-in/passkey/options",
  query: [],
  body: [],
  answer: "json",
  codes: ["internal", "malformed_request", "origin_not_allowed", "rate_limited", "unavailable", "validation_failed"],
  selectsTransport: true,
  issuesSession: false,
  changesSession: false,
};

export type PasskeysSignInVerifyInput = {
  credential: AssertionCredential;
  remember_me?: boolean;
};

export type PasskeysSignInVerifyOutput = SignInOutput & {
  session_token?: string;
};

export type PasskeysSignInVerifyCode = "account_disabled" | "hook_unavailable" | "internal" | "invalid_credentials" | "invalid_token" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "second_factor_only" | "sign_up_not_permitted" | "unavailable" | "validation_failed" | "wrong_browser";

const passkeysSignInVerify: Operation<PasskeysSignInVerifyCode> = {
  id: "passkeys.sign_in_verify",
  method: "POST",
  path: "/v1/sign-in/passkey/verify",
  query: [],
  body: ["credential", "remember_me"],
  answer: "json",
  codes: ["account_disabled", "hook_unavailable", "internal", "invalid_credentials", "invalid_token", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "second_factor_only", "sign_up_not_permitted", "unavailable", "validation_failed", "wrong_browser"],
  selectsTransport: true,
  issuesSession: true,
  changesSession: true,
};

export type PasskeysSignUpOptionsInput = {
  token: string;
};

export type PasskeysSignUpOptionsOutput = CreationOptions;

export type PasskeysSignUpOptionsCode = "challenge_consumed" | "challenge_expired" | "internal" | "invalid_token" | "malformed_request" | "origin_not_allowed" | "rate_limited" | "sign_up_not_permitted" | "unavailable" | "validation_failed";

const passkeysSignUpOptions: Operation<PasskeysSignUpOptionsCode> = {
  id: "passkeys.sign_up_options",
  method: "POST",
  path: "/v1/sign-up/passkey/options",
  query: [],
  body: ["token"],
  answer: "json",
  codes: ["challenge_consumed", "challenge_expired", "internal", "invalid_token", "malformed_request", "origin_not_allowed", "rate_limited", "sign_up_not_permitted", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type PasskeysSignUpVerifyInput = {
  credential: RegistrationCredential;
  name?: string;
  token: string;
};

export type PasskeysSignUpVerifyOutput = SignUpVerifyOutput;

export type PasskeysSignUpVerifyCode = "account_disabled" | "already_exists" | "challenge_consumed" | "challenge_expired" | "hook_unavailable" | "internal" | "invalid_token" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "sign_up_not_permitted" | "unavailable" | "validation_failed";

const passkeysSignUpVerify: Operation<PasskeysSignUpVerifyCode> = {
  id: "passkeys.sign_up_verify",
  method: "POST",
  path: "/v1/sign-up/passkey/verify",
  query: [],
  body: ["credential", "name", "token"],
  answer: "json",
  codes: ["account_disabled", "already_exists", "challenge_consumed", "challenge_expired", "hook_unavailable", "internal", "invalid_token", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "sign_up_not_permitted", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: true,
};

export type PasskeysStepUpOptionsOutput = RequestOptions;

export type PasskeysStepUpOptionsCode = "internal" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const passkeysStepUpOptions: Operation<PasskeysStepUpOptionsCode> = {
  id: "passkeys.step_up_options",
  method: "POST",
  path: "/v1/reauthenticate/passkey/options",
  query: [],
  body: [],
  answer: "json",
  codes: ["internal", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type PasswordlessCompleteEmailSignInInput = {
  challenge_id?: string;
  code?: string;
  token?: string;
};

export type PasswordlessCompleteEmailSignInOutput = SignInOutput & {
  session_token?: string;
};

export type PasswordlessCompleteEmailSignInCode = "account_disabled" | "already_exists" | "challenge_consumed" | "challenge_expired" | "hook_unavailable" | "internal" | "invalid_credentials" | "invalid_token" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "sign_up_not_permitted" | "unavailable" | "validation_failed" | "wrong_browser";

const passwordlessCompleteEmailSignIn: Operation<PasswordlessCompleteEmailSignInCode> = {
  id: "passwordless.complete_email_sign_in",
  method: "POST",
  path: "/v1/sign-in/email/complete",
  query: [],
  body: ["challenge_id", "code", "token"],
  answer: "json",
  codes: ["account_disabled", "already_exists", "challenge_consumed", "challenge_expired", "hook_unavailable", "internal", "invalid_credentials", "invalid_token", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "sign_up_not_permitted", "unavailable", "validation_failed", "wrong_browser"],
  selectsTransport: true,
  issuesSession: true,
  changesSession: true,
};

export type PasswordlessCompleteEmailStepUpInput = {
  token: string;
};

export type PasswordlessCompleteEmailStepUpOutput = CurrentSession & {
  session_token?: string;
};

export type PasswordlessCompleteEmailStepUpCode = "account_disabled" | "challenge_consumed" | "challenge_expired" | "internal" | "invalid_token" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed" | "wrong_browser";

const passwordlessCompleteEmailStepUp: Operation<PasswordlessCompleteEmailStepUpCode> = {
  id: "passwordless.complete_email_step_up",
  method: "POST",
  path: "/v1/reauthenticate/email/complete",
  query: [],
  body: ["token"],
  answer: "json",
  codes: ["account_disabled", "challenge_consumed", "challenge_expired", "internal", "invalid_token", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed", "wrong_browser"],
  selectsTransport: true,
  issuesSession: true,
  changesSession: true,
};

export type PasswordlessExchangeHandoffInput = {
  code: string;
  code_verifier: string;
};

export type PasswordlessExchangeHandoffOutput = SignInOutput & {
  session_token?: string;
};

export type PasswordlessExchangeHandoffCode = "account_disabled" | "hook_unavailable" | "internal" | "invalid_token" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "sign_up_not_permitted" | "unavailable" | "validation_failed";

const passwordlessExchangeHandoff: Operation<PasswordlessExchangeHandoffCode> = {
  id: "passwordless.exchange_handoff",
  method: "POST",
  path: "/v1/handoff/exchange",
  query: [],
  body: ["code", "code_verifier"],
  answer: "json",
  codes: ["account_disabled", "hook_unavailable", "internal", "invalid_token", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "sign_up_not_permitted", "unavailable", "validation_failed"],
  selectsTransport: true,
  issuesSession: true,
  changesSession: true,
};

export type PasswordlessRequestEmailSignInInput = {
  email: string;
  name?: string;
  remember_me?: boolean;
};

export type PasswordlessRequestEmailSignInOutput = RequestEmailSignInOutput;

export type PasswordlessRequestEmailSignInCode = "internal" | "malformed_request" | "origin_not_allowed" | "rate_limited" | "unavailable" | "validation_failed";

const passwordlessRequestEmailSignIn: Operation<PasswordlessRequestEmailSignInCode> = {
  id: "passwordless.request_email_sign_in",
  method: "POST",
  path: "/v1/sign-in/email",
  query: [],
  body: ["email", "name", "remember_me"],
  answer: "json",
  codes: ["internal", "malformed_request", "origin_not_allowed", "rate_limited", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type PasswordlessRequestEmailStepUpOutput = RequestEmailStepUpOutput;

export type PasswordlessRequestEmailStepUpCode = "email_not_verified" | "internal" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const passwordlessRequestEmailStepUp: Operation<PasswordlessRequestEmailStepUpCode> = {
  id: "passwordless.request_email_step_up",
  method: "POST",
  path: "/v1/reauthenticate/email",
  query: [],
  body: [],
  answer: "json",
  codes: ["email_not_verified", "internal", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type PasswordlessRequestSignInCodeInput = {
  id: string;
};

export type PasswordlessRequestSignInCodeOutput = RequestCodeOutput;

export type PasswordlessRequestSignInCodeCode = "challenge_consumed" | "challenge_expired" | "email_not_verified" | "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "rate_limited" | "unavailable" | "validation_failed";

const passwordlessRequestSignInCode: Operation<PasswordlessRequestSignInCodeCode> = {
  id: "passwordless.request_sign_in_code",
  method: "POST",
  path: "/v1/challenges/{id}/email-code",
  query: [],
  body: [],
  answer: "json",
  codes: ["challenge_consumed", "challenge_expired", "email_not_verified", "internal", "malformed_request", "not_found", "origin_not_allowed", "rate_limited", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type PasswordlessRequestStepUpCodeOutput = RequestCodeOutput;

export type PasswordlessRequestStepUpCodeCode = "email_not_verified" | "internal" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const passwordlessRequestStepUpCode: Operation<PasswordlessRequestStepUpCodeCode> = {
  id: "passwordless.request_step_up_code",
  method: "POST",
  path: "/v1/reauthenticate/email-code",
  query: [],
  body: [],
  answer: "json",
  codes: ["email_not_verified", "internal", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type PasswordlessStartHandoffInput = {
  code_challenge: string;
};

export type PasswordlessStartHandoffOutput = StartHandoffOutput;

export type PasswordlessStartHandoffCode = "internal" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unauthenticated" | "unavailable" | "validation_failed";

const passwordlessStartHandoff: Operation<PasswordlessStartHandoffCode> = {
  id: "passwordless.start_handoff",
  method: "POST",
  path: "/v1/handoff",
  query: [],
  body: ["code_challenge"],
  answer: "json",
  codes: ["internal", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type TokensCreateInput = {
  audience: string;
};

export type TokensCreateOutput = TokenOutput;

export type TokensCreateCode = "hook_unavailable" | "internal" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unauthenticated" | "unavailable" | "validation_failed";

const tokensCreate: Operation<TokensCreateCode> = {
  id: "tokens.create",
  method: "POST",
  path: "/v1/token",
  query: [],
  body: ["audience"],
  answer: "json",
  codes: ["hook_unavailable", "internal", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type TokensJwksOutput = KeySetOutput;

export type TokensJwksCode = "internal" | "malformed_request" | "origin_not_allowed" | "rate_limited" | "unavailable" | "validation_failed";

const tokensJwks: Operation<TokensJwksCode> = {
  id: "tokens.jwks",
  method: "GET",
  path: "/v1/jwks",
  query: [],
  body: null,
  answer: "json",
  codes: ["internal", "malformed_request", "origin_not_allowed", "rate_limited", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type TwoFactorClearTrustedDeviceInput = {
  id: string;
};

export type TwoFactorClearTrustedDeviceOutput = undefined;

export type TwoFactorClearTrustedDeviceCode = "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unauthenticated" | "unavailable" | "validation_failed";

const twoFactorClearTrustedDevice: Operation<TwoFactorClearTrustedDeviceCode> = {
  id: "two_factor.clear_trusted_device",
  method: "DELETE",
  path: "/v1/two-factor/trusted-devices/{id}",
  query: [],
  body: null,
  answer: "none",
  codes: ["internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type TwoFactorConfirmEnrollmentInput = {
  id: string;
  code: string;
};

export type TwoFactorConfirmEnrollmentOutput = EnrollmentOutput & {
  session_token?: string;
};

export type TwoFactorConfirmEnrollmentCode = "account_disabled" | "already_exists" | "challenge_consumed" | "challenge_expired" | "hook_unavailable" | "internal" | "invalid_credentials" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "sign_up_not_permitted" | "unavailable" | "validation_failed";

const twoFactorConfirmEnrollment: Operation<TwoFactorConfirmEnrollmentCode> = {
  id: "two_factor.confirm_enrollment",
  method: "POST",
  path: "/v1/challenges/{id}/totp-enrollment/confirm",
  query: [],
  body: ["code"],
  answer: "json",
  codes: ["account_disabled", "already_exists", "challenge_consumed", "challenge_expired", "hook_unavailable", "internal", "invalid_credentials", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "sign_up_not_permitted", "unavailable", "validation_failed"],
  selectsTransport: true,
  issuesSession: true,
  changesSession: true,
};

export type TwoFactorConfirmTotpInput = {
  code: string;
};

export type TwoFactorConfirmTotpOutput = RecoveryCodes;

export type TwoFactorConfirmTotpCode = "challenge_expired" | "internal" | "invalid_credentials" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const twoFactorConfirmTotp: Operation<TwoFactorConfirmTotpCode> = {
  id: "two_factor.confirm_totp",
  method: "POST",
  path: "/v1/two-factor/totp/confirm",
  query: [],
  body: ["code"],
  answer: "json",
  codes: ["challenge_expired", "internal", "invalid_credentials", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type TwoFactorDeleteTotpOutput = undefined;

export type TwoFactorDeleteTotpCode = "conflict" | "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const twoFactorDeleteTotp: Operation<TwoFactorDeleteTotpCode> = {
  id: "two_factor.delete_totp",
  method: "DELETE",
  path: "/v1/two-factor/totp",
  query: [],
  body: null,
  answer: "none",
  codes: ["conflict", "internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type TwoFactorDisablePasskeyOutput = undefined;

export type TwoFactorDisablePasskeyCode = "conflict" | "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const twoFactorDisablePasskey: Operation<TwoFactorDisablePasskeyCode> = {
  id: "two_factor.disable_passkey",
  method: "DELETE",
  path: "/v1/two-factor/passkey",
  query: [],
  body: null,
  answer: "none",
  codes: ["conflict", "internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type TwoFactorEnablePasskeyOutput = RecoveryCodes;

export type TwoFactorEnablePasskeyCode = "already_exists" | "conflict" | "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const twoFactorEnablePasskey: Operation<TwoFactorEnablePasskeyCode> = {
  id: "two_factor.enable_passkey",
  method: "POST",
  path: "/v1/two-factor/passkey",
  query: [],
  body: [],
  answer: "json",
  codes: ["already_exists", "conflict", "internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type TwoFactorEnrollTotpOutput = TotpEnrollment;

export type TwoFactorEnrollTotpCode = "already_exists" | "internal" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const twoFactorEnrollTotp: Operation<TwoFactorEnrollTotpCode> = {
  id: "two_factor.enroll_totp",
  method: "POST",
  path: "/v1/two-factor/totp/enroll",
  query: [],
  body: [],
  answer: "json",
  codes: ["already_exists", "internal", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type TwoFactorReplaceRecoveryCodesOutput = RecoveryCodes;

export type TwoFactorReplaceRecoveryCodesCode = "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "reauthentication_required" | "unauthenticated" | "unavailable" | "validation_failed";

const twoFactorReplaceRecoveryCodes: Operation<TwoFactorReplaceRecoveryCodesCode> = {
  id: "two_factor.replace_recovery_codes",
  method: "POST",
  path: "/v1/two-factor/recovery-codes",
  query: [],
  body: [],
  answer: "json",
  codes: ["internal", "malformed_request", "not_found", "origin_not_allowed", "permission_denied", "rate_limited", "reauthentication_required", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type TwoFactorStartEnrollmentInput = {
  id: string;
};

export type TwoFactorStartEnrollmentOutput = TotpEnrollment;

export type TwoFactorStartEnrollmentCode = "already_exists" | "challenge_consumed" | "challenge_expired" | "internal" | "malformed_request" | "not_found" | "origin_not_allowed" | "rate_limited" | "unavailable" | "validation_failed";

const twoFactorStartEnrollment: Operation<TwoFactorStartEnrollmentCode> = {
  id: "two_factor.start_enrollment",
  method: "POST",
  path: "/v1/challenges/{id}/totp-enrollment",
  query: [],
  body: [],
  answer: "json",
  codes: ["already_exists", "challenge_consumed", "challenge_expired", "internal", "malformed_request", "not_found", "origin_not_allowed", "rate_limited", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

export type TwoFactorStatusOutput = TwoFactorStatus;

export type TwoFactorStatusCode = "internal" | "malformed_request" | "origin_not_allowed" | "permission_denied" | "rate_limited" | "unauthenticated" | "unavailable" | "validation_failed";

const twoFactorStatus: Operation<TwoFactorStatusCode> = {
  id: "two_factor.status",
  method: "GET",
  path: "/v1/two-factor",
  query: [],
  body: null,
  answer: "json",
  codes: ["internal", "malformed_request", "origin_not_allowed", "permission_denied", "rate_limited", "unauthenticated", "unavailable", "validation_failed"],
  selectsTransport: false,
  issuesSession: false,
  changesSession: false,
};

/** The operations of each feature. */
export interface Operations {
  admin: {
    /**
     * Bans a user and revokes the sessions. The caller must have user:ban.
     *
     * `POST /v1/admin/users/{id}/ban`
     */
    banUser(input: AdminBanUserInput, options?: CallOptions): Promise<Result<AdminBanUserOutput, AdminBanUserCode>>;
    /**
     * Changes the name and the address of a user. The caller must have user:update, and also user:set_email for the address.
     *
     * `PATCH /v1/admin/users/{id}`
     */
    changeUser(input: AdminChangeUserInput, options?: CallOptions): Promise<Result<AdminChangeUserOutput, AdminChangeUserCode>>;
    /**
     * Counts the users with the same filters as the list. The caller must have user:list.
     *
     * `GET /v1/admin/users/count`
     */
    countUsers(input?: AdminCountUsersInput, options?: CallOptions): Promise<Result<AdminCountUsersOutput, AdminCountUsersCode>>;
    /**
     * Creates a user and sends the link to set a first password. The caller must have user:create, and also user:set_role to give roles.
     *
     * `POST /v1/admin/users`
     */
    createUser(input: AdminCreateUserInput, options?: CallOptions): Promise<Result<AdminCreateUserOutput, AdminCreateUserCode>>;
    /**
     * Deletes a user. A restore is possible. The caller must have user:delete.
     *
     * `DELETE /v1/admin/users/{id}`
     */
    deleteUser(input: AdminDeleteUserInput, options?: CallOptions): Promise<Result<AdminDeleteUserOutput, AdminDeleteUserCode>>;
    /**
     * Gives one user, also a deleted user. The caller must have user:get.
     *
     * `GET /v1/admin/users/{id}`
     */
    getUser(input: AdminGetUserInput, options?: CallOptions): Promise<Result<AdminGetUserOutput, AdminGetUserCode>>;
    /**
     * Lists the sessions of a user. The caller must have session:list.
     *
     * `GET /v1/admin/users/{id}/sessions`
     */
    listUserSessions(input: AdminListUserSessionsInput, options?: CallOptions): Promise<Result<AdminListUserSessionsOutput, AdminListUserSessionsCode>>;
    /**
     * Lists the users. The caller must have user:list.
     *
     * `GET /v1/admin/users`
     */
    listUsers(input?: AdminListUsersInput, options?: CallOptions): Promise<Result<AdminListUsersOutput, AdminListUsersCode>>;
    /**
     * Gives the number of rows that a purge of a deleted organization removes. The caller must have organization:purge.
     *
     * `POST /v1/admin/organizations/{id}/purge-plan`
     */
    planOrganizationPurge(input: AdminPlanOrganizationPurgeInput, options?: CallOptions): Promise<Result<AdminPlanOrganizationPurgeOutput, AdminPlanOrganizationPurgeCode>>;
    /**
     * Gives the number of rows that a purge of a deleted user removes. The caller must have user:purge.
     *
     * `POST /v1/admin/users/{id}/purge-plan`
     */
    planUserPurge(input: AdminPlanUserPurgeInput, options?: CallOptions): Promise<Result<AdminPlanUserPurgeOutput, AdminPlanUserPurgeCode>>;
    /**
     * Removes a deleted organization and all owned data with the plan of the plan route. No restore is possible. The caller must have organization:purge.
     *
     * `POST /v1/admin/organizations/{id}/purge`
     */
    purgeOrganization(input: AdminPurgeOrganizationInput, options?: CallOptions): Promise<Result<AdminPurgeOrganizationOutput, AdminPurgeOrganizationCode>>;
    /**
     * Removes a deleted user and all owned data with the plan of the plan route. No restore is possible. The caller must have user:purge.
     *
     * `POST /v1/admin/users/{id}/purge`
     */
    purgeUser(input: AdminPurgeUserInput, options?: CallOptions): Promise<Result<AdminPurgeUserOutput, AdminPurgeUserCode>>;
    /**
     * Removes the second factors of a user. The caller must have user:reset_factors.
     *
     * `DELETE /v1/admin/users/{id}/factors`
     */
    resetFactors(input: AdminResetFactorsInput, options?: CallOptions): Promise<Result<AdminResetFactorsOutput, AdminResetFactorsCode>>;
    /**
     * Sends a link to set a password to a user. The caller must have user:reset_password.
     *
     * `POST /v1/admin/users/{id}/password-reset`
     */
    resetPassword(input: AdminResetPasswordInput, options?: CallOptions): Promise<Result<AdminResetPasswordOutput, AdminResetPasswordCode>>;
    /**
     * Restores a deleted organization. The caller must have organization:restore.
     *
     * `POST /v1/admin/organizations/{id}/restore`
     */
    restoreOrganization(input: AdminRestoreOrganizationInput, options?: CallOptions): Promise<Result<AdminRestoreOrganizationOutput, AdminRestoreOrganizationCode>>;
    /**
     * Restores a deleted user. The caller must have user:restore.
     *
     * `POST /v1/admin/users/{id}/restore`
     */
    restoreUser(input: AdminRestoreUserInput, options?: CallOptions): Promise<Result<AdminRestoreUserOutput, AdminRestoreUserCode>>;
    /**
     * Revokes the sessions of a user and ends the open sign-ins. The caller must have session:revoke.
     *
     * `DELETE /v1/admin/users/{id}/sessions`
     */
    revokeUserSessions(input: AdminRevokeUserSessionsInput, options?: CallOptions): Promise<Result<AdminRevokeUserSessionsOutput, AdminRevokeUserSessionsCode>>;
    /**
     * Replaces the global roles of a user. The caller must have user:set_role and each permission of the two lists of roles.
     *
     * `PUT /v1/admin/users/{id}/roles`
     */
    setGlobalRoles(input: AdminSetGlobalRolesInput, options?: CallOptions): Promise<Result<AdminSetGlobalRolesOutput, AdminSetGlobalRolesCode>>;
    /**
     * Ends the ban of a user. The caller must have user:ban.
     *
     * `DELETE /v1/admin/users/{id}/ban`
     */
    unbanUser(input: AdminUnbanUserInput, options?: CallOptions): Promise<Result<AdminUnbanUserOutput, AdminUnbanUserCode>>;
  };
  apiKeys: {
    /**
     * Changes the name, the scopes, the expiry or the limit of an API key of the user. An expired key cannot change.
     *
     * `PATCH /v1/api-keys/{id}`
     */
    change(input: ApiKeysChangeInput, options?: CallOptions): Promise<Result<ApiKeysChangeOutput, ApiKeysChangeCode>>;
    /**
     * Changes the name, the scopes, the expiry or the limit of an API key of a principal. An expired key cannot change.
     *
     * `PATCH /v1/principals/{id}/api-keys/{key}`
     */
    changeForPrincipal(input: ApiKeysChangeForPrincipalInput, options?: CallOptions): Promise<Result<ApiKeysChangeForPrincipalOutput, ApiKeysChangeForPrincipalCode>>;
    /**
     * Creates an API key for the user. The response shows the secret one time only.
     *
     * `POST /v1/api-keys`
     */
    create(input: ApiKeysCreateInput, options?: CallOptions): Promise<Result<ApiKeysCreateOutput, ApiKeysCreateCode>>;
    /**
     * Creates an API key for a principal. The response shows the secret one time only.
     *
     * `POST /v1/principals/{id}/api-keys`
     */
    createForPrincipal(input: ApiKeysCreateForPrincipalInput, options?: CallOptions): Promise<Result<ApiKeysCreateForPrincipalOutput, ApiKeysCreateForPrincipalCode>>;
    /**
     * Gives one API key of the user, without the secret.
     *
     * `GET /v1/api-keys/{id}`
     */
    get(input: ApiKeysGetInput, options?: CallOptions): Promise<Result<ApiKeysGetOutput, ApiKeysGetCode>>;
    /**
     * Gives one API key of a principal, without the secret.
     *
     * `GET /v1/principals/{id}/api-keys/{key}`
     */
    getForPrincipal(input: ApiKeysGetForPrincipalInput, options?: CallOptions): Promise<Result<ApiKeysGetForPrincipalOutput, ApiKeysGetForPrincipalCode>>;
    /**
     * Gives the identity of the session or the API key of the request.
     *
     * `GET /v1/identity`
     */
    identity(options?: CallOptions): Promise<Result<ApiKeysIdentityOutput, ApiKeysIdentityCode>>;
    /**
     * Lists the API keys of the user, without secrets.
     *
     * `GET /v1/api-keys`
     */
    list(options?: CallOptions): Promise<Result<ApiKeysListOutput, ApiKeysListCode>>;
    /**
     * Lists the API keys of a principal, without secrets.
     *
     * `GET /v1/principals/{id}/api-keys`
     */
    listForPrincipal(input: ApiKeysListForPrincipalInput, options?: CallOptions): Promise<Result<ApiKeysListForPrincipalOutput, ApiKeysListForPrincipalCode>>;
    /**
     * Revokes an API key of the user. The effect is immediate.
     *
     * `DELETE /v1/api-keys/{id}`
     */
    revoke(input: ApiKeysRevokeInput, options?: CallOptions): Promise<Result<ApiKeysRevokeOutput, ApiKeysRevokeCode>>;
    /**
     * Revokes an API key of a principal. The effect is immediate.
     *
     * `DELETE /v1/principals/{id}/api-keys/{key}`
     */
    revokeForPrincipal(input: ApiKeysRevokeForPrincipalInput, options?: CallOptions): Promise<Result<ApiKeysRevokeForPrincipalOutput, ApiKeysRevokeForPrincipalCode>>;
  };
  credentials: {
    /**
     * Cancels the pending email change. Its two links then stop.
     *
     * `DELETE /v1/email/change`
     */
    cancelEmailChange(options?: CallOptions): Promise<Result<CredentialsCancelEmailChangeOutput, CredentialsCancelEmailChangeCode>>;
    /**
     * Changes the password, revokes the other sessions and rotates the session token.
     *
     * `POST /v1/password/change`
     */
    changePassword(input: CredentialsChangePasswordInput, options?: CallOptions): Promise<Result<CredentialsChangePasswordOutput, CredentialsChangePasswordCode>>;
    /**
     * Checks a password reset token and does not close it.
     *
     * `POST /v1/password/reset-check`
     */
    checkReset(input: CredentialsCheckResetInput, options?: CallOptions): Promise<Result<CredentialsCheckResetOutput, CredentialsCheckResetCode>>;
    /**
     * Answers one link of an email change. The change applies after the last link.
     *
     * `POST /v1/email/change/confirm`
     */
    confirmEmailChange(input: CredentialsConfirmEmailChangeInput, options?: CallOptions): Promise<Result<CredentialsConfirmEmailChangeOutput, CredentialsConfirmEmailChangeCode>>;
    /**
     * Starts an email change. The response does not show if the new address has an account.
     *
     * `POST /v1/email/change`
     */
    requestEmailChange(input: CredentialsRequestEmailChangeInput, options?: CallOptions): Promise<Result<CredentialsRequestEmailChangeOutput, CredentialsRequestEmailChangeCode>>;
    /**
     * Asks for a password reset link. The response does not show if the address has an account.
     *
     * `POST /v1/password/reset-request`
     */
    requestReset(input: CredentialsRequestResetInput, options?: CallOptions): Promise<Result<CredentialsRequestResetOutput, CredentialsRequestResetCode>>;
    /**
     * Asks for a new verification link. The response does not show if the address waits for one.
     *
     * `POST /v1/email/verification-request`
     */
    requestVerification(input: CredentialsRequestVerificationInput, options?: CallOptions): Promise<Result<CredentialsRequestVerificationOutput, CredentialsRequestVerificationCode>>;
    /**
     * Sets a new password with a reset token, and revokes each session.
     *
     * `POST /v1/password/reset`
     */
    resetPassword(input: CredentialsResetPasswordInput, options?: CallOptions): Promise<Result<CredentialsResetPasswordOutput, CredentialsResetPasswordCode>>;
    /**
     * Sets a first password for an account that has no password.
     *
     * `POST /v1/password/set`
     */
    setPassword(input: CredentialsSetPasswordInput, options?: CallOptions): Promise<Result<CredentialsSetPasswordOutput, CredentialsSetPasswordCode>>;
    /**
     * Signs in with an email address and a password.
     *
     * `POST /v1/sign-in/password`
     */
    signIn(input: CredentialsSignInInput, options?: CallOptions): Promise<Result<CredentialsSignInOutput, CredentialsSignInCode>>;
    /**
     * Signs up an email address. The response does not show if the address has an account.
     *
     * `POST /v1/sign-up/password`
     */
    signUp(input: CredentialsSignUpInput, options?: CallOptions): Promise<Result<CredentialsSignUpOutput, CredentialsSignUpCode>>;
    /**
     * Verifies the address of a sign-up and sets the first password.
     *
     * `POST /v1/email/verify`
     */
    verifyEmail(input: CredentialsVerifyEmailInput, options?: CallOptions): Promise<Result<CredentialsVerifyEmailOutput, CredentialsVerifyEmailCode>>;
  };
  kernel: {
    /**
     * Changes the name and the image of the current user. Null removes a value.
     *
     * `PATCH /v1/user`
     */
    changeUser(input?: KernelChangeUserInput, options?: CallOptions): Promise<Result<KernelChangeUserOutput, KernelChangeUserCode>>;
    /**
     * Cancels a sign-in that the user did not start, and stops the first factor of this sign-in.
     *
     * `POST /v1/challenges/{id}/deny`
     */
    denySignIn(input: KernelDenySignInInput, options?: CallOptions): Promise<Result<KernelDenySignInOutput, KernelDenySignInCode>>;
    /**
     * Gives the capabilities document, if the application enabled it.
     *
     * `GET /v1/config`
     */
    getCapabilities(options?: CallOptions): Promise<Result<KernelGetCapabilitiesOutput, KernelGetCapabilitiesCode>>;
    /**
     * Shows that the server is in operation. It reads no database.
     *
     * `GET /v1/health`
     */
    getHealth(options?: CallOptions): Promise<Result<KernelGetHealthOutput, KernelGetHealthCode>>;
    /**
     * Gives the OpenAPI 3.1 document of the enabled features.
     *
     * `GET /v1/openapi.json`
     */
    getOpenapi(options?: CallOptions): Promise<Result<KernelGetOpenapiOutput, KernelGetOpenapiCode>>;
    /**
     * Gives the current session and user.
     *
     * `GET /v1/session`
     */
    getSession(options?: CallOptions): Promise<Result<KernelGetSessionOutput, KernelGetSessionCode>>;
    /**
     * Shows the password, the linked providers and the second factors of the current user.
     *
     * `GET /v1/user/sign-in-methods`
     */
    getSignInMethods(options?: CallOptions): Promise<Result<KernelGetSignInMethodsOutput, KernelGetSignInMethodsCode>>;
    /**
     * Gives the current user.
     *
     * `GET /v1/user`
     */
    getUser(options?: CallOptions): Promise<Result<KernelGetUserOutput, KernelGetUserCode>>;
    /**
     * Lists the known devices of the user.
     *
     * `GET /v1/devices`
     */
    listDevices(options?: CallOptions): Promise<Result<KernelListDevicesOutput, KernelListDevicesCode>>;
    /**
     * Lists the sessions of the user.
     *
     * `GET /v1/sessions`
     */
    listSessions(options?: CallOptions): Promise<Result<KernelListSessionsOutput, KernelListSessionsCode>>;
    /**
     * Proves presence again to make the session fresh.
     *
     * `POST /v1/reauthenticate`
     */
    reauthenticate(input: KernelReauthenticateInput, options?: CallOptions): Promise<Result<KernelReauthenticateOutput, KernelReauthenticateCode>>;
    /**
     * Revokes one known device.
     *
     * `DELETE /v1/devices/{id}`
     */
    revokeDevice(input: KernelRevokeDeviceInput, options?: CallOptions): Promise<Result<KernelRevokeDeviceOutput, KernelRevokeDeviceCode>>;
    /**
     * Revokes one session by identifier.
     *
     * `DELETE /v1/sessions/{id}`
     */
    revokeSession(input: KernelRevokeSessionInput, options?: CallOptions): Promise<Result<KernelRevokeSessionOutput, KernelRevokeSessionCode>>;
    /**
     * Revokes all sessions, or all sessions except the current one.
     *
     * `POST /v1/sessions/revoke`
     */
    revokeSessions(input?: KernelRevokeSessionsInput, options?: CallOptions): Promise<Result<KernelRevokeSessionsOutput, KernelRevokeSessionsCode>>;
    /**
     * Signs out.
     *
     * `DELETE /v1/session`
     */
    signOut(options?: CallOptions): Promise<Result<KernelSignOutOutput, KernelSignOutCode>>;
    /**
     * Answers a pending challenge with a factor.
     *
     * `POST /v1/challenges/{id}/verify`
     */
    verifyChallenge(input: KernelVerifyChallengeInput, options?: CallOptions): Promise<Result<KernelVerifyChallengeOutput, KernelVerifyChallengeCode>>;
  };
  oauthClient: {
    /**
     * Gives a nonce for a sign-in with an ID token from the client. A browser also gets the nonce in a cookie.
     *
     * `POST /v1/sign-in/oauth/{provider}/id-token/options`
     */
    idTokenOptions(input: OauthClientIdTokenOptionsInput, options?: CallOptions): Promise<Result<OauthClientIdTokenOptionsOutput, OauthClientIdTokenOptionsCode>>;
    /**
     * Verifies an ID token from the client, for example from Google One Tap, and signs the user in.
     *
     * `POST /v1/sign-in/oauth/{provider}/id-token`
     */
    idTokenSignIn(input: OauthClientIdTokenSignInInput, options?: CallOptions): Promise<Result<OauthClientIdTokenSignInOutput, OauthClientIdTokenSignInCode>>;
    /**
     * Starts a link of a provider to the user and gives the URL of the provider.
     *
     * `POST /v1/user/identities/{provider}/link`
     */
    linkIdentity(input: OauthClientLinkIdentityInput, options?: CallOptions): Promise<Result<OauthClientLinkIdentityOutput, OauthClientLinkIdentityCode>>;
    /**
     * Lists the linked providers.
     *
     * `GET /v1/user/identities`
     */
    listIdentities(options?: CallOptions): Promise<Result<OauthClientListIdentitiesOutput, OauthClientListIdentitiesCode>>;
    /**
     * Starts a sign-in with a provider and gives the URL of the provider.
     *
     * `POST /v1/sign-in/oauth/{provider}`
     */
    startSignIn(input: OauthClientStartSignInInput, options?: CallOptions): Promise<Result<OauthClientStartSignInOutput, OauthClientStartSignInCode>>;
    /**
     * Starts a step-up through a provider and gives the URL of the provider.
     *
     * `POST /v1/reauthenticate/oauth/{provider}`
     */
    startStepUp(input: OauthClientStartStepUpInput, options?: CallOptions): Promise<Result<OauthClientStartStepUpOutput, OauthClientStartStepUpCode>>;
    /**
     * Unlinks a provider. The last sign-in method stays.
     *
     * `DELETE /v1/user/identities/{id}`
     */
    unlinkIdentity(input: OauthClientUnlinkIdentityInput, options?: CallOptions): Promise<Result<OauthClientUnlinkIdentityOutput, OauthClientUnlinkIdentityCode>>;
  };
  oauthProvider: {
    /**
     * Changes an OAuth client. A list replaces the full list. The caller must have oauth_client:update.
     *
     * `PATCH /v1/oauth/clients/{id}`
     */
    changeClient(input: OauthProviderChangeClientInput, options?: CallOptions): Promise<Result<OauthProviderChangeClientOutput, OauthProviderChangeClientCode>>;
    /**
     * Changes an OAuth resource. A list replaces the full list. The caller must have oauth_resource:update.
     *
     * `PATCH /v1/admin/oauth/resources/{id}`
     */
    changeResource(input: OauthProviderChangeResourceInput, options?: CallOptions): Promise<Result<OauthProviderChangeResourceOutput, OauthProviderChangeResourceCode>>;
    /**
     * Confirms a logout request. It ends the session of the browser if the request has no hint, or if the hint names this session.
     *
     * `POST /v1/oauth/logout-requests/{id}/confirm`
     */
    confirmLogoutRequest(input: OauthProviderConfirmLogoutRequestInput, options?: CallOptions): Promise<Result<OauthProviderConfirmLogoutRequestOutput, OauthProviderConfirmLogoutRequestCode>>;
    /**
     * Gives the next step of an authorization request: sign_in_required, consent_required or redirect.
     *
     * `POST /v1/oauth/requests/{id}/continue`
     */
    continueRequest(input: OauthProviderContinueRequestInput, options?: CallOptions): Promise<Result<OauthProviderContinueRequestOutput, OauthProviderContinueRequestCode>>;
    /**
     * Creates an OAuth client. Only this response has the secret. The caller must have oauth_client:create.
     *
     * `POST /v1/oauth/clients`
     */
    createClient(input: OauthProviderCreateClientInput, options?: CallOptions): Promise<Result<OauthProviderCreateClientOutput, OauthProviderCreateClientCode>>;
    /**
     * Creates an OAuth resource. The caller must have oauth_resource:create.
     *
     * `POST /v1/admin/oauth/resources`
     */
    createResource(input: OauthProviderCreateResourceInput, options?: CallOptions): Promise<Result<OauthProviderCreateResourceOutput, OauthProviderCreateResourceCode>>;
    /**
     * Accepts or refuses an authorization request. The answer is redirect or sign_in_required.
     *
     * `POST /v1/oauth/requests/{id}/decision`
     */
    decideRequest(input: OauthProviderDecideRequestInput, options?: CallOptions): Promise<Result<OauthProviderDecideRequestOutput, OauthProviderDecideRequestCode>>;
    /**
     * Deletes an OAuth client. The caller must have oauth_client:delete.
     *
     * `DELETE /v1/oauth/clients/{id}`
     */
    deleteClient(input: OauthProviderDeleteClientInput, options?: CallOptions): Promise<Result<OauthProviderDeleteClientOutput, OauthProviderDeleteClientCode>>;
    /**
     * Removes a consent of the user, and the open codes of the client for the resource.
     *
     * `DELETE /v1/oauth/consents/{id}`
     */
    deleteConsent(input: OauthProviderDeleteConsentInput, options?: CallOptions): Promise<Result<OauthProviderDeleteConsentOutput, OauthProviderDeleteConsentCode>>;
    /**
     * Deletes an OAuth resource and its link to each client. The caller must have oauth_resource:delete.
     *
     * `DELETE /v1/admin/oauth/resources/{id}`
     */
    deleteResource(input: OauthProviderDeleteResourceInput, options?: CallOptions): Promise<Result<OauthProviderDeleteResourceOutput, OauthProviderDeleteResourceCode>>;
    /**
     * Gives one OAuth client. The caller must have oauth_client:get.
     *
     * `GET /v1/oauth/clients/{id}`
     */
    getClient(input: OauthProviderGetClientInput, options?: CallOptions): Promise<Result<OauthProviderGetClientOutput, OauthProviderGetClientCode>>;
    /**
     * Gives the details of a logout request. The browser must have the cookie of the request.
     *
     * `GET /v1/oauth/logout-requests/{id}`
     */
    getLogoutRequest(input: OauthProviderGetLogoutRequestInput, options?: CallOptions): Promise<Result<OauthProviderGetLogoutRequestOutput, OauthProviderGetLogoutRequestCode>>;
    /**
     * Gives the details of an authorization request. The browser must have the cookie of the request.
     *
     * `GET /v1/oauth/requests/{id}`
     */
    getRequest(input: OauthProviderGetRequestInput, options?: CallOptions): Promise<Result<OauthProviderGetRequestOutput, OauthProviderGetRequestCode>>;
    /**
     * Gives one OAuth resource. The caller must have oauth_resource:get.
     *
     * `GET /v1/admin/oauth/resources/{id}`
     */
    getResource(input: OauthProviderGetResourceInput, options?: CallOptions): Promise<Result<OauthProviderGetResourceOutput, OauthProviderGetResourceCode>>;
    /**
     * Lists the OAuth clients. The caller must have oauth_client:list.
     *
     * `GET /v1/oauth/clients`
     */
    listClients(input?: OauthProviderListClientsInput, options?: CallOptions): Promise<Result<OauthProviderListClientsOutput, OauthProviderListClientsCode>>;
    /**
     * Lists the consents that the user gave to the OAuth clients.
     *
     * `GET /v1/oauth/consents`
     */
    listConsents(input?: OauthProviderListConsentsInput, options?: CallOptions): Promise<Result<OauthProviderListConsentsOutput, OauthProviderListConsentsCode>>;
    /**
     * Lists the OAuth resources. The caller must have oauth_resource:list.
     *
     * `GET /v1/admin/oauth/resources`
     */
    listResources(input?: OauthProviderListResourcesInput, options?: CallOptions): Promise<Result<OauthProviderListResourcesOutput, OauthProviderListResourcesCode>>;
    /**
     * Replaces the secret of an OAuth client. The old secret stops at once. The caller must have oauth_client:rotate_secret.
     *
     * `POST /v1/oauth/clients/{id}/rotate-secret`
     */
    rotateClientSecret(input: OauthProviderRotateClientSecretInput, options?: CallOptions): Promise<Result<OauthProviderRotateClientSecretOutput, OauthProviderRotateClientSecretCode>>;
  };
  organizations: {
    /**
     * Accepts an invitation with the token of the link or with the identifier. The verified address of the caller must be the invited address. Gives the organization.
     *
     * `POST /v1/invitations/accept`
     */
    acceptInvitation(input?: OrganizationsAcceptInvitationInput, options?: CallOptions): Promise<Result<OrganizationsAcceptInvitationOutput, OrganizationsAcceptInvitationCode>>;
    /**
     * Cancels a pending invitation. The caller must have invitation:cancel.
     *
     * `DELETE /v1/organizations/{org}/invitations/{id}`
     */
    cancelInvitation(input: OrganizationsCancelInvitationInput, options?: CallOptions): Promise<Result<OrganizationsCancelInvitationOutput, OrganizationsCancelInvitationCode>>;
    /**
     * Changes the name, the slug or the logo of an organization. The caller must have organization:update.
     *
     * `PATCH /v1/organizations/{org}`
     */
    change(input: OrganizationsChangeInput, options?: CallOptions): Promise<Result<OrganizationsChangeOutput, OrganizationsChangeCode>>;
    /**
     * Changes the roles of a member. The caller must have member:update and each permission of the roles, and also member:read for a different member. Only an owner can give or remove the role owner, or change an owner. A change of the role owner must have a fresh session.
     *
     * `PATCH /v1/organizations/{org}/members/{user}`
     */
    changeMember(input: OrganizationsChangeMemberInput, options?: CallOptions): Promise<Result<OrganizationsChangeMemberOutput, OrganizationsChangeMemberCode>>;
    /**
     * Shows which of the permissions the caller has in the organization. The answer is only advice for a user interface.
     *
     * `POST /v1/organizations/{org}/permissions/check`
     */
    checkPermissions(input: OrganizationsCheckPermissionsInput, options?: CallOptions): Promise<Result<OrganizationsCheckPermissionsOutput, OrganizationsCheckPermissionsCode>>;
    /**
     * Tells if a slug is free. It does not tell who has the slug.
     *
     * `POST /v1/organizations/slug-check`
     */
    checkSlug(input: OrganizationsCheckSlugInput, options?: CallOptions): Promise<Result<OrganizationsCheckSlugOutput, OrganizationsCheckSlugCode>>;
    /**
     * Gives the number of the members. The caller must have member:read.
     *
     * `GET /v1/organizations/{org}/members/count`
     */
    countMembers(input: OrganizationsCountMembersInput, options?: CallOptions): Promise<Result<OrganizationsCountMembersOutput, OrganizationsCountMembersCode>>;
    /**
     * Creates an organization. The caller is its first owner.
     *
     * `POST /v1/organizations`
     */
    create(input: OrganizationsCreateInput, options?: CallOptions): Promise<Result<OrganizationsCreateOutput, OrganizationsCreateCode>>;
    /**
     * Invites a person to the organization and sends a message to the address. The caller must have invitation:create and each permission of the roles. Only an owner can invite an owner, and with a fresh session. The invitation replaces the pending invitation to the same address.
     *
     * `POST /v1/organizations/{org}/invitations`
     */
    createInvitation(input: OrganizationsCreateInvitationInput, options?: CallOptions): Promise<Result<OrganizationsCreateInvitationOutput, OrganizationsCreateInvitationCode>>;
    /**
     * Deletes an organization. The caller must have organization:delete.
     *
     * `DELETE /v1/organizations/{org}`
     */
    delete(input: OrganizationsDeleteInput, options?: CallOptions): Promise<Result<OrganizationsDeleteOutput, OrganizationsDeleteCode>>;
    /**
     * Gives one organization of the caller.
     *
     * `GET /v1/organizations/{org}`
     */
    get(input: OrganizationsGetInput, options?: CallOptions): Promise<Result<OrganizationsGetOutput, OrganizationsGetCode>>;
    /**
     * Gives one invitation. The caller must have invitation:read.
     *
     * `GET /v1/organizations/{org}/invitations/{id}`
     */
    getInvitation(input: OrganizationsGetInvitationInput, options?: CallOptions): Promise<Result<OrganizationsGetInvitationOutput, OrganizationsGetInvitationCode>>;
    /**
     * Gives one member. The caller must have member:read for the row of a different user.
     *
     * `GET /v1/organizations/{org}/members/{user}`
     */
    getMember(input: OrganizationsGetMemberInput, options?: CallOptions): Promise<Result<OrganizationsGetMemberOutput, OrganizationsGetMemberCode>>;
    /**
     * Ends the membership of the caller. The last owner cannot leave. An owner must have a fresh session.
     *
     * `POST /v1/organizations/{org}/leave`
     */
    leave(input: OrganizationsLeaveInput, options?: CallOptions): Promise<Result<OrganizationsLeaveOutput, OrganizationsLeaveCode>>;
    /**
     * Lists the organizations of the caller.
     *
     * `GET /v1/organizations`
     */
    list(input?: OrganizationsListInput, options?: CallOptions): Promise<Result<OrganizationsListOutput, OrganizationsListCode>>;
    /**
     * Lists the invitations of the organization with each state. The caller must have invitation:read.
     *
     * `GET /v1/organizations/{org}/invitations`
     */
    listInvitations(input: OrganizationsListInvitationsInput, options?: CallOptions): Promise<Result<OrganizationsListInvitationsOutput, OrganizationsListInvitationsCode>>;
    /**
     * Lists the members. The caller must have member:read.
     *
     * `GET /v1/organizations/{org}/members`
     */
    listMembers(input: OrganizationsListMembersInput, options?: CallOptions): Promise<Result<OrganizationsListMembersOutput, OrganizationsListMembersCode>>;
    /**
     * Lists the open invitations to the verified address of the caller.
     *
     * `GET /v1/invitations`
     */
    listReceivedInvitations(input?: OrganizationsListReceivedInvitationsInput, options?: CallOptions): Promise<Result<OrganizationsListReceivedInvitationsOutput, OrganizationsListReceivedInvitationsCode>>;
    /**
     * Selects the preferred organization of the session. Only a member can select it. No permission check uses it.
     *
     * `PUT /v1/session/organization`
     */
    prefer(input: OrganizationsPreferInput, options?: CallOptions): Promise<Result<OrganizationsPreferOutput, OrganizationsPreferCode>>;
    /**
     * Removes the preferred organization of the session.
     *
     * `DELETE /v1/session/organization`
     */
    preferNone(options?: CallOptions): Promise<Result<OrganizationsPreferNoneOutput, OrganizationsPreferNoneCode>>;
    /**
     * Rejects an invitation with the token of the link or with the identifier. The verified address of the caller must be the invited address.
     *
     * `POST /v1/invitations/reject`
     */
    rejectInvitation(input?: OrganizationsRejectInvitationInput, options?: CallOptions): Promise<Result<OrganizationsRejectInvitationOutput, OrganizationsRejectInvitationCode>>;
    /**
     * Removes a member. The caller must have member:delete and each permission of the roles of the member. Only an owner can remove an owner, and with a fresh session.
     *
     * `DELETE /v1/organizations/{org}/members/{user}`
     */
    removeMember(input: OrganizationsRemoveMemberInput, options?: CallOptions): Promise<Result<OrganizationsRemoveMemberOutput, OrganizationsRemoveMemberCode>>;
  };
  passkeys: {
    /**
     * Deletes a passkey of the user.
     *
     * `DELETE /v1/passkeys/{id}`
     */
    delete(input: PasskeysDeleteInput, options?: CallOptions): Promise<Result<PasskeysDeleteOutput, PasskeysDeleteCode>>;
    /**
     * Gives the request options of a passkey as the second factor of a pending sign-in. A new request ends the earlier challenge.
     *
     * `POST /v1/challenges/{id}/passkey-options`
     */
    factorOptions(input: PasskeysFactorOptionsInput, options?: CallOptions): Promise<Result<PasskeysFactorOptionsOutput, PasskeysFactorOptionsCode>>;
    /**
     * Lists the passkeys of the user, without the public keys and the credential identifiers.
     *
     * `GET /v1/passkeys`
     */
    list(options?: CallOptions): Promise<Result<PasskeysListOutput, PasskeysListCode>>;
    /**
     * Gives the creation options of a passkey registration. A new request ends the earlier challenge of the user.
     *
     * `POST /v1/passkeys/registration/options`
     */
    registrationOptions(options?: CallOptions): Promise<Result<PasskeysRegistrationOptionsOutput, PasskeysRegistrationOptionsCode>>;
    /**
     * Verifies the response of the browser and stores the passkey.
     *
     * `POST /v1/passkeys/registration/verify`
     */
    registrationVerify(input: PasskeysRegistrationVerifyInput, options?: CallOptions): Promise<Result<PasskeysRegistrationVerifyOutput, PasskeysRegistrationVerifyCode>>;
    /**
     * Changes the name of a passkey of the user.
     *
     * `PATCH /v1/passkeys/{id}`
     */
    rename(input: PasskeysRenameInput, options?: CallOptions): Promise<Result<PasskeysRenameOutput, PasskeysRenameCode>>;
    /**
     * Gives the request options of a passkey sign-in. A browser also gets the challenge in a cookie.
     *
     * `POST /v1/sign-in/passkey/options`
     */
    signInOptions(options?: CallOptions): Promise<Result<PasskeysSignInOptionsOutput, PasskeysSignInOptionsCode>>;
    /**
     * Verifies the assertion of the browser and signs the user in.
     *
     * `POST /v1/sign-in/passkey/verify`
     */
    signInVerify(input: PasskeysSignInVerifyInput, options?: CallOptions): Promise<Result<PasskeysSignInVerifyOutput, PasskeysSignInVerifyCode>>;
    /**
     * Gives the creation options of a sign-up with a passkey for the token of the sign-up link. The route does not use the link.
     *
     * `POST /v1/sign-up/passkey/options`
     */
    signUpOptions(input: PasskeysSignUpOptionsInput, options?: CallOptions): Promise<Result<PasskeysSignUpOptionsOutput, PasskeysSignUpOptionsCode>>;
    /**
     * Verifies the response of the browser, and creates the user with the passkey. Only the browser that signed up gets a session.
     *
     * `POST /v1/sign-up/passkey/verify`
     */
    signUpVerify(input: PasskeysSignUpVerifyInput, options?: CallOptions): Promise<Result<PasskeysSignUpVerifyOutput, PasskeysSignUpVerifyCode>>;
    /**
     * Gives the request options of a passkey step-up of the session. A new request ends the earlier challenge.
     *
     * `POST /v1/reauthenticate/passkey/options`
     */
    stepUpOptions(options?: CallOptions): Promise<Result<PasskeysStepUpOptionsOutput, PasskeysStepUpOptionsCode>>;
  };
  passwordless: {
    /**
     * Completes an email sign-in with the token of the link or with the code.
     *
     * `POST /v1/sign-in/email/complete`
     */
    completeEmailSignIn(input?: PasswordlessCompleteEmailSignInInput, options?: CallOptions): Promise<Result<PasswordlessCompleteEmailSignInOutput, PasswordlessCompleteEmailSignInCode>>;
    /**
     * Completes a step-up with the token of the link, and rotates the session token.
     *
     * `POST /v1/reauthenticate/email/complete`
     */
    completeEmailStepUp(input: PasswordlessCompleteEmailStepUpInput, options?: CallOptions): Promise<Result<PasswordlessCompleteEmailStepUpOutput, PasswordlessCompleteEmailStepUpCode>>;
    /**
     * Gives a new session for a handoff code and its PKCE verifier.
     *
     * `POST /v1/handoff/exchange`
     */
    exchangeHandoff(input: PasswordlessExchangeHandoffInput, options?: CallOptions): Promise<Result<PasswordlessExchangeHandoffOutput, PasswordlessExchangeHandoffCode>>;
    /**
     * Asks for a sign-in link. The response does not show if the address has an account.
     *
     * `POST /v1/sign-in/email`
     */
    requestEmailSignIn(input: PasswordlessRequestEmailSignInInput, options?: CallOptions): Promise<Result<PasswordlessRequestEmailSignInOutput, PasswordlessRequestEmailSignInCode>>;
    /**
     * Sends a step-up link to the verified address of the user.
     *
     * `POST /v1/reauthenticate/email`
     */
    requestEmailStepUp(options?: CallOptions): Promise<Result<PasswordlessRequestEmailStepUpOutput, PasswordlessRequestEmailStepUpCode>>;
    /**
     * Sends a code as the second factor of a pending sign-in.
     *
     * `POST /v1/challenges/{id}/email-code`
     */
    requestSignInCode(input: PasswordlessRequestSignInCodeInput, options?: CallOptions): Promise<Result<PasswordlessRequestSignInCodeOutput, PasswordlessRequestSignInCodeCode>>;
    /**
     * Sends a step-up code to the verified address of the user.
     *
     * `POST /v1/reauthenticate/email-code`
     */
    requestStepUpCode(options?: CallOptions): Promise<Result<PasswordlessRequestStepUpCodeOutput, PasswordlessRequestStepUpCodeCode>>;
    /**
     * Gives a single-use code that moves the session to a different context.
     *
     * `POST /v1/handoff`
     */
    startHandoff(input: PasswordlessStartHandoffInput, options?: CallOptions): Promise<Result<PasswordlessStartHandoffOutput, PasswordlessStartHandoffCode>>;
  };
  tokens: {
    /**
     * Issues a short-lived ML-DSA token for one audience. A session gets a new token for the same audience after half of the life of the last token.
     *
     * `POST /v1/token`
     */
    create(input: TokensCreateInput, options?: CallOptions): Promise<Result<TokensCreateOutput, TokensCreateCode>>;
    /**
     * Gives the key set that verifies the tokens. A client can keep it for 5 minutes.
     *
     * `GET /v1/jwks`
     */
    jwks(options?: CallOptions): Promise<Result<TokensJwksOutput, TokensJwksCode>>;
  };
  twoFactor: {
    /**
     * Clears "do not ask again on this device" of one known device. The device stays known.
     *
     * `DELETE /v1/two-factor/trusted-devices/{id}`
     */
    clearTrustedDevice(input: TwoFactorClearTrustedDeviceInput, options?: CallOptions): Promise<Result<TwoFactorClearTrustedDeviceOutput, TwoFactorClearTrustedDeviceCode>>;
    /**
     * Makes the TOTP factor active with a valid code, completes the sign-in, and gives the recovery codes.
     *
     * `POST /v1/challenges/{id}/totp-enrollment/confirm`
     */
    confirmEnrollment(input: TwoFactorConfirmEnrollmentInput, options?: CallOptions): Promise<Result<TwoFactorConfirmEnrollmentOutput, TwoFactorConfirmEnrollmentCode>>;
    /**
     * Makes the pending TOTP factor active with a valid code, and gives the recovery codes.
     *
     * `POST /v1/two-factor/totp/confirm`
     */
    confirmTotp(input: TwoFactorConfirmTotpInput, options?: CallOptions): Promise<Result<TwoFactorConfirmTotpOutput, TwoFactorConfirmTotpCode>>;
    /**
     * Removes the TOTP factor and the recovery codes.
     *
     * `DELETE /v1/two-factor/totp`
     */
    deleteTotp(options?: CallOptions): Promise<Result<TwoFactorDeleteTotpOutput, TwoFactorDeleteTotpCode>>;
    /**
     * Turns off the passkey as a second factor. The passkeys stay as sign-in methods.
     *
     * `DELETE /v1/two-factor/passkey`
     */
    disablePasskey(options?: CallOptions): Promise<Result<TwoFactorDisablePasskeyOutput, TwoFactorDisablePasskeyCode>>;
    /**
     * Turns on the passkey as a second factor, and gives the recovery codes one time. The list is empty if the user has TOTP.
     *
     * `POST /v1/two-factor/passkey`
     */
    enablePasskey(options?: CallOptions): Promise<Result<TwoFactorEnablePasskeyOutput, TwoFactorEnablePasskeyCode>>;
    /**
     * Starts a TOTP enrollment and gives the otpauth URI. The factor stays pending until a valid code confirms it.
     *
     * `POST /v1/two-factor/totp/enroll`
     */
    enrollTotp(options?: CallOptions): Promise<Result<TwoFactorEnrollTotpOutput, TwoFactorEnrollTotpCode>>;
    /**
     * Makes a new set of recovery codes. The new set replaces the old set.
     *
     * `POST /v1/two-factor/recovery-codes`
     */
    replaceRecoveryCodes(options?: CallOptions): Promise<Result<TwoFactorReplaceRecoveryCodesOutput, TwoFactorReplaceRecoveryCodesCode>>;
    /**
     * Gives a TOTP secret to a user who must enroll a second factor to sign in. A second request gives a new secret.
     *
     * `POST /v1/challenges/{id}/totp-enrollment`
     */
    startEnrollment(input: TwoFactorStartEnrollmentInput, options?: CallOptions): Promise<Result<TwoFactorStartEnrollmentOutput, TwoFactorStartEnrollmentCode>>;
    /**
     * Gives the second factors of the user and the count of the recovery codes that remain.
     *
     * `GET /v1/two-factor`
     */
    status(options?: CallOptions): Promise<Result<TwoFactorStatusOutput, TwoFactorStatusCode>>;
  };
}

/** Makes the functions of the operations. Each function calls `send`. */
export function operations(send: Send): Operations {
  return {
    admin: {
      banUser: (input, options) => send<AdminBanUserOutput, AdminBanUserCode>(adminBanUser, input, options),
      changeUser: (input, options) => send<AdminChangeUserOutput, AdminChangeUserCode>(adminChangeUser, input, options),
      countUsers: (input, options) => send<AdminCountUsersOutput, AdminCountUsersCode>(adminCountUsers, input, options),
      createUser: (input, options) => send<AdminCreateUserOutput, AdminCreateUserCode>(adminCreateUser, input, options),
      deleteUser: (input, options) => send<AdminDeleteUserOutput, AdminDeleteUserCode>(adminDeleteUser, input, options),
      getUser: (input, options) => send<AdminGetUserOutput, AdminGetUserCode>(adminGetUser, input, options),
      listUserSessions: (input, options) => send<AdminListUserSessionsOutput, AdminListUserSessionsCode>(adminListUserSessions, input, options),
      listUsers: (input, options) => send<AdminListUsersOutput, AdminListUsersCode>(adminListUsers, input, options),
      planOrganizationPurge: (input, options) => send<AdminPlanOrganizationPurgeOutput, AdminPlanOrganizationPurgeCode>(adminPlanOrganizationPurge, input, options),
      planUserPurge: (input, options) => send<AdminPlanUserPurgeOutput, AdminPlanUserPurgeCode>(adminPlanUserPurge, input, options),
      purgeOrganization: (input, options) => send<AdminPurgeOrganizationOutput, AdminPurgeOrganizationCode>(adminPurgeOrganization, input, options),
      purgeUser: (input, options) => send<AdminPurgeUserOutput, AdminPurgeUserCode>(adminPurgeUser, input, options),
      resetFactors: (input, options) => send<AdminResetFactorsOutput, AdminResetFactorsCode>(adminResetFactors, input, options),
      resetPassword: (input, options) => send<AdminResetPasswordOutput, AdminResetPasswordCode>(adminResetPassword, input, options),
      restoreOrganization: (input, options) => send<AdminRestoreOrganizationOutput, AdminRestoreOrganizationCode>(adminRestoreOrganization, input, options),
      restoreUser: (input, options) => send<AdminRestoreUserOutput, AdminRestoreUserCode>(adminRestoreUser, input, options),
      revokeUserSessions: (input, options) => send<AdminRevokeUserSessionsOutput, AdminRevokeUserSessionsCode>(adminRevokeUserSessions, input, options),
      setGlobalRoles: (input, options) => send<AdminSetGlobalRolesOutput, AdminSetGlobalRolesCode>(adminSetGlobalRoles, input, options),
      unbanUser: (input, options) => send<AdminUnbanUserOutput, AdminUnbanUserCode>(adminUnbanUser, input, options),
    },
    apiKeys: {
      change: (input, options) => send<ApiKeysChangeOutput, ApiKeysChangeCode>(apiKeysChange, input, options),
      changeForPrincipal: (input, options) => send<ApiKeysChangeForPrincipalOutput, ApiKeysChangeForPrincipalCode>(apiKeysChangeForPrincipal, input, options),
      create: (input, options) => send<ApiKeysCreateOutput, ApiKeysCreateCode>(apiKeysCreate, input, options),
      createForPrincipal: (input, options) => send<ApiKeysCreateForPrincipalOutput, ApiKeysCreateForPrincipalCode>(apiKeysCreateForPrincipal, input, options),
      get: (input, options) => send<ApiKeysGetOutput, ApiKeysGetCode>(apiKeysGet, input, options),
      getForPrincipal: (input, options) => send<ApiKeysGetForPrincipalOutput, ApiKeysGetForPrincipalCode>(apiKeysGetForPrincipal, input, options),
      identity: (options) => send<ApiKeysIdentityOutput, ApiKeysIdentityCode>(apiKeysIdentity, undefined, options),
      list: (options) => send<ApiKeysListOutput, ApiKeysListCode>(apiKeysList, undefined, options),
      listForPrincipal: (input, options) => send<ApiKeysListForPrincipalOutput, ApiKeysListForPrincipalCode>(apiKeysListForPrincipal, input, options),
      revoke: (input, options) => send<ApiKeysRevokeOutput, ApiKeysRevokeCode>(apiKeysRevoke, input, options),
      revokeForPrincipal: (input, options) => send<ApiKeysRevokeForPrincipalOutput, ApiKeysRevokeForPrincipalCode>(apiKeysRevokeForPrincipal, input, options),
    },
    credentials: {
      cancelEmailChange: (options) => send<CredentialsCancelEmailChangeOutput, CredentialsCancelEmailChangeCode>(credentialsCancelEmailChange, undefined, options),
      changePassword: (input, options) => send<CredentialsChangePasswordOutput, CredentialsChangePasswordCode>(credentialsChangePassword, input, options),
      checkReset: (input, options) => send<CredentialsCheckResetOutput, CredentialsCheckResetCode>(credentialsCheckReset, input, options),
      confirmEmailChange: (input, options) => send<CredentialsConfirmEmailChangeOutput, CredentialsConfirmEmailChangeCode>(credentialsConfirmEmailChange, input, options),
      requestEmailChange: (input, options) => send<CredentialsRequestEmailChangeOutput, CredentialsRequestEmailChangeCode>(credentialsRequestEmailChange, input, options),
      requestReset: (input, options) => send<CredentialsRequestResetOutput, CredentialsRequestResetCode>(credentialsRequestReset, input, options),
      requestVerification: (input, options) => send<CredentialsRequestVerificationOutput, CredentialsRequestVerificationCode>(credentialsRequestVerification, input, options),
      resetPassword: (input, options) => send<CredentialsResetPasswordOutput, CredentialsResetPasswordCode>(credentialsResetPassword, input, options),
      setPassword: (input, options) => send<CredentialsSetPasswordOutput, CredentialsSetPasswordCode>(credentialsSetPassword, input, options),
      signIn: (input, options) => send<CredentialsSignInOutput, CredentialsSignInCode>(credentialsSignIn, input, options),
      signUp: (input, options) => send<CredentialsSignUpOutput, CredentialsSignUpCode>(credentialsSignUp, input, options),
      verifyEmail: (input, options) => send<CredentialsVerifyEmailOutput, CredentialsVerifyEmailCode>(credentialsVerifyEmail, input, options),
    },
    kernel: {
      changeUser: (input, options) => send<KernelChangeUserOutput, KernelChangeUserCode>(kernelChangeUser, input, options),
      denySignIn: (input, options) => send<KernelDenySignInOutput, KernelDenySignInCode>(kernelDenySignIn, input, options),
      getCapabilities: (options) => send<KernelGetCapabilitiesOutput, KernelGetCapabilitiesCode>(kernelGetCapabilities, undefined, options),
      getHealth: (options) => send<KernelGetHealthOutput, KernelGetHealthCode>(kernelGetHealth, undefined, options),
      getOpenapi: (options) => send<KernelGetOpenapiOutput, KernelGetOpenapiCode>(kernelGetOpenapi, undefined, options),
      getSession: (options) => send<KernelGetSessionOutput, KernelGetSessionCode>(kernelGetSession, undefined, options),
      getSignInMethods: (options) => send<KernelGetSignInMethodsOutput, KernelGetSignInMethodsCode>(kernelGetSignInMethods, undefined, options),
      getUser: (options) => send<KernelGetUserOutput, KernelGetUserCode>(kernelGetUser, undefined, options),
      listDevices: (options) => send<KernelListDevicesOutput, KernelListDevicesCode>(kernelListDevices, undefined, options),
      listSessions: (options) => send<KernelListSessionsOutput, KernelListSessionsCode>(kernelListSessions, undefined, options),
      reauthenticate: (input, options) => send<KernelReauthenticateOutput, KernelReauthenticateCode>(kernelReauthenticate, input, options),
      revokeDevice: (input, options) => send<KernelRevokeDeviceOutput, KernelRevokeDeviceCode>(kernelRevokeDevice, input, options),
      revokeSession: (input, options) => send<KernelRevokeSessionOutput, KernelRevokeSessionCode>(kernelRevokeSession, input, options),
      revokeSessions: (input, options) => send<KernelRevokeSessionsOutput, KernelRevokeSessionsCode>(kernelRevokeSessions, input, options),
      signOut: (options) => send<KernelSignOutOutput, KernelSignOutCode>(kernelSignOut, undefined, options),
      verifyChallenge: (input, options) => send<KernelVerifyChallengeOutput, KernelVerifyChallengeCode>(kernelVerifyChallenge, input, options),
    },
    oauthClient: {
      idTokenOptions: (input, options) => send<OauthClientIdTokenOptionsOutput, OauthClientIdTokenOptionsCode>(oauthClientIdTokenOptions, input, options),
      idTokenSignIn: (input, options) => send<OauthClientIdTokenSignInOutput, OauthClientIdTokenSignInCode>(oauthClientIdTokenSignIn, input, options),
      linkIdentity: (input, options) => send<OauthClientLinkIdentityOutput, OauthClientLinkIdentityCode>(oauthClientLinkIdentity, input, options),
      listIdentities: (options) => send<OauthClientListIdentitiesOutput, OauthClientListIdentitiesCode>(oauthClientListIdentities, undefined, options),
      startSignIn: (input, options) => send<OauthClientStartSignInOutput, OauthClientStartSignInCode>(oauthClientStartSignIn, input, options),
      startStepUp: (input, options) => send<OauthClientStartStepUpOutput, OauthClientStartStepUpCode>(oauthClientStartStepUp, input, options),
      unlinkIdentity: (input, options) => send<OauthClientUnlinkIdentityOutput, OauthClientUnlinkIdentityCode>(oauthClientUnlinkIdentity, input, options),
    },
    oauthProvider: {
      changeClient: (input, options) => send<OauthProviderChangeClientOutput, OauthProviderChangeClientCode>(oauthProviderChangeClient, input, options),
      changeResource: (input, options) => send<OauthProviderChangeResourceOutput, OauthProviderChangeResourceCode>(oauthProviderChangeResource, input, options),
      confirmLogoutRequest: (input, options) => send<OauthProviderConfirmLogoutRequestOutput, OauthProviderConfirmLogoutRequestCode>(oauthProviderConfirmLogoutRequest, input, options),
      continueRequest: (input, options) => send<OauthProviderContinueRequestOutput, OauthProviderContinueRequestCode>(oauthProviderContinueRequest, input, options),
      createClient: (input, options) => send<OauthProviderCreateClientOutput, OauthProviderCreateClientCode>(oauthProviderCreateClient, input, options),
      createResource: (input, options) => send<OauthProviderCreateResourceOutput, OauthProviderCreateResourceCode>(oauthProviderCreateResource, input, options),
      decideRequest: (input, options) => send<OauthProviderDecideRequestOutput, OauthProviderDecideRequestCode>(oauthProviderDecideRequest, input, options),
      deleteClient: (input, options) => send<OauthProviderDeleteClientOutput, OauthProviderDeleteClientCode>(oauthProviderDeleteClient, input, options),
      deleteConsent: (input, options) => send<OauthProviderDeleteConsentOutput, OauthProviderDeleteConsentCode>(oauthProviderDeleteConsent, input, options),
      deleteResource: (input, options) => send<OauthProviderDeleteResourceOutput, OauthProviderDeleteResourceCode>(oauthProviderDeleteResource, input, options),
      getClient: (input, options) => send<OauthProviderGetClientOutput, OauthProviderGetClientCode>(oauthProviderGetClient, input, options),
      getLogoutRequest: (input, options) => send<OauthProviderGetLogoutRequestOutput, OauthProviderGetLogoutRequestCode>(oauthProviderGetLogoutRequest, input, options),
      getRequest: (input, options) => send<OauthProviderGetRequestOutput, OauthProviderGetRequestCode>(oauthProviderGetRequest, input, options),
      getResource: (input, options) => send<OauthProviderGetResourceOutput, OauthProviderGetResourceCode>(oauthProviderGetResource, input, options),
      listClients: (input, options) => send<OauthProviderListClientsOutput, OauthProviderListClientsCode>(oauthProviderListClients, input, options),
      listConsents: (input, options) => send<OauthProviderListConsentsOutput, OauthProviderListConsentsCode>(oauthProviderListConsents, input, options),
      listResources: (input, options) => send<OauthProviderListResourcesOutput, OauthProviderListResourcesCode>(oauthProviderListResources, input, options),
      rotateClientSecret: (input, options) => send<OauthProviderRotateClientSecretOutput, OauthProviderRotateClientSecretCode>(oauthProviderRotateClientSecret, input, options),
    },
    organizations: {
      acceptInvitation: (input, options) => send<OrganizationsAcceptInvitationOutput, OrganizationsAcceptInvitationCode>(organizationsAcceptInvitation, input, options),
      cancelInvitation: (input, options) => send<OrganizationsCancelInvitationOutput, OrganizationsCancelInvitationCode>(organizationsCancelInvitation, input, options),
      change: (input, options) => send<OrganizationsChangeOutput, OrganizationsChangeCode>(organizationsChange, input, options),
      changeMember: (input, options) => send<OrganizationsChangeMemberOutput, OrganizationsChangeMemberCode>(organizationsChangeMember, input, options),
      checkPermissions: (input, options) => send<OrganizationsCheckPermissionsOutput, OrganizationsCheckPermissionsCode>(organizationsCheckPermissions, input, options),
      checkSlug: (input, options) => send<OrganizationsCheckSlugOutput, OrganizationsCheckSlugCode>(organizationsCheckSlug, input, options),
      countMembers: (input, options) => send<OrganizationsCountMembersOutput, OrganizationsCountMembersCode>(organizationsCountMembers, input, options),
      create: (input, options) => send<OrganizationsCreateOutput, OrganizationsCreateCode>(organizationsCreate, input, options),
      createInvitation: (input, options) => send<OrganizationsCreateInvitationOutput, OrganizationsCreateInvitationCode>(organizationsCreateInvitation, input, options),
      delete: (input, options) => send<OrganizationsDeleteOutput, OrganizationsDeleteCode>(organizationsDelete, input, options),
      get: (input, options) => send<OrganizationsGetOutput, OrganizationsGetCode>(organizationsGet, input, options),
      getInvitation: (input, options) => send<OrganizationsGetInvitationOutput, OrganizationsGetInvitationCode>(organizationsGetInvitation, input, options),
      getMember: (input, options) => send<OrganizationsGetMemberOutput, OrganizationsGetMemberCode>(organizationsGetMember, input, options),
      leave: (input, options) => send<OrganizationsLeaveOutput, OrganizationsLeaveCode>(organizationsLeave, input, options),
      list: (input, options) => send<OrganizationsListOutput, OrganizationsListCode>(organizationsList, input, options),
      listInvitations: (input, options) => send<OrganizationsListInvitationsOutput, OrganizationsListInvitationsCode>(organizationsListInvitations, input, options),
      listMembers: (input, options) => send<OrganizationsListMembersOutput, OrganizationsListMembersCode>(organizationsListMembers, input, options),
      listReceivedInvitations: (input, options) => send<OrganizationsListReceivedInvitationsOutput, OrganizationsListReceivedInvitationsCode>(organizationsListReceivedInvitations, input, options),
      prefer: (input, options) => send<OrganizationsPreferOutput, OrganizationsPreferCode>(organizationsPrefer, input, options),
      preferNone: (options) => send<OrganizationsPreferNoneOutput, OrganizationsPreferNoneCode>(organizationsPreferNone, undefined, options),
      rejectInvitation: (input, options) => send<OrganizationsRejectInvitationOutput, OrganizationsRejectInvitationCode>(organizationsRejectInvitation, input, options),
      removeMember: (input, options) => send<OrganizationsRemoveMemberOutput, OrganizationsRemoveMemberCode>(organizationsRemoveMember, input, options),
    },
    passkeys: {
      delete: (input, options) => send<PasskeysDeleteOutput, PasskeysDeleteCode>(passkeysDelete, input, options),
      factorOptions: (input, options) => send<PasskeysFactorOptionsOutput, PasskeysFactorOptionsCode>(passkeysFactorOptions, input, options),
      list: (options) => send<PasskeysListOutput, PasskeysListCode>(passkeysList, undefined, options),
      registrationOptions: (options) => send<PasskeysRegistrationOptionsOutput, PasskeysRegistrationOptionsCode>(passkeysRegistrationOptions, undefined, options),
      registrationVerify: (input, options) => send<PasskeysRegistrationVerifyOutput, PasskeysRegistrationVerifyCode>(passkeysRegistrationVerify, input, options),
      rename: (input, options) => send<PasskeysRenameOutput, PasskeysRenameCode>(passkeysRename, input, options),
      signInOptions: (options) => send<PasskeysSignInOptionsOutput, PasskeysSignInOptionsCode>(passkeysSignInOptions, undefined, options),
      signInVerify: (input, options) => send<PasskeysSignInVerifyOutput, PasskeysSignInVerifyCode>(passkeysSignInVerify, input, options),
      signUpOptions: (input, options) => send<PasskeysSignUpOptionsOutput, PasskeysSignUpOptionsCode>(passkeysSignUpOptions, input, options),
      signUpVerify: (input, options) => send<PasskeysSignUpVerifyOutput, PasskeysSignUpVerifyCode>(passkeysSignUpVerify, input, options),
      stepUpOptions: (options) => send<PasskeysStepUpOptionsOutput, PasskeysStepUpOptionsCode>(passkeysStepUpOptions, undefined, options),
    },
    passwordless: {
      completeEmailSignIn: (input, options) => send<PasswordlessCompleteEmailSignInOutput, PasswordlessCompleteEmailSignInCode>(passwordlessCompleteEmailSignIn, input, options),
      completeEmailStepUp: (input, options) => send<PasswordlessCompleteEmailStepUpOutput, PasswordlessCompleteEmailStepUpCode>(passwordlessCompleteEmailStepUp, input, options),
      exchangeHandoff: (input, options) => send<PasswordlessExchangeHandoffOutput, PasswordlessExchangeHandoffCode>(passwordlessExchangeHandoff, input, options),
      requestEmailSignIn: (input, options) => send<PasswordlessRequestEmailSignInOutput, PasswordlessRequestEmailSignInCode>(passwordlessRequestEmailSignIn, input, options),
      requestEmailStepUp: (options) => send<PasswordlessRequestEmailStepUpOutput, PasswordlessRequestEmailStepUpCode>(passwordlessRequestEmailStepUp, undefined, options),
      requestSignInCode: (input, options) => send<PasswordlessRequestSignInCodeOutput, PasswordlessRequestSignInCodeCode>(passwordlessRequestSignInCode, input, options),
      requestStepUpCode: (options) => send<PasswordlessRequestStepUpCodeOutput, PasswordlessRequestStepUpCodeCode>(passwordlessRequestStepUpCode, undefined, options),
      startHandoff: (input, options) => send<PasswordlessStartHandoffOutput, PasswordlessStartHandoffCode>(passwordlessStartHandoff, input, options),
    },
    tokens: {
      create: (input, options) => send<TokensCreateOutput, TokensCreateCode>(tokensCreate, input, options),
      jwks: (options) => send<TokensJwksOutput, TokensJwksCode>(tokensJwks, undefined, options),
    },
    twoFactor: {
      clearTrustedDevice: (input, options) => send<TwoFactorClearTrustedDeviceOutput, TwoFactorClearTrustedDeviceCode>(twoFactorClearTrustedDevice, input, options),
      confirmEnrollment: (input, options) => send<TwoFactorConfirmEnrollmentOutput, TwoFactorConfirmEnrollmentCode>(twoFactorConfirmEnrollment, input, options),
      confirmTotp: (input, options) => send<TwoFactorConfirmTotpOutput, TwoFactorConfirmTotpCode>(twoFactorConfirmTotp, input, options),
      deleteTotp: (options) => send<TwoFactorDeleteTotpOutput, TwoFactorDeleteTotpCode>(twoFactorDeleteTotp, undefined, options),
      disablePasskey: (options) => send<TwoFactorDisablePasskeyOutput, TwoFactorDisablePasskeyCode>(twoFactorDisablePasskey, undefined, options),
      enablePasskey: (options) => send<TwoFactorEnablePasskeyOutput, TwoFactorEnablePasskeyCode>(twoFactorEnablePasskey, undefined, options),
      enrollTotp: (options) => send<TwoFactorEnrollTotpOutput, TwoFactorEnrollTotpCode>(twoFactorEnrollTotp, undefined, options),
      replaceRecoveryCodes: (options) => send<TwoFactorReplaceRecoveryCodesOutput, TwoFactorReplaceRecoveryCodesCode>(twoFactorReplaceRecoveryCodes, undefined, options),
      startEnrollment: (input, options) => send<TwoFactorStartEnrollmentOutput, TwoFactorStartEnrollmentCode>(twoFactorStartEnrollment, input, options),
      status: (options) => send<TwoFactorStatusOutput, TwoFactorStatusCode>(twoFactorStatus, undefined, options),
    },
  };
}
