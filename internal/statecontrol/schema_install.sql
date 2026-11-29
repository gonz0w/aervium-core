-- SPDX-License-Identifier: BSD-3-Clause
-- Fixed transactional schema/grant plan, derived from the admitted fixture DDL.
-- No roles, databases, keys, credentials, psql commands or transaction control.

-- schema-step: REVOKE
REVOKE ALL ON DATABASE "{{database}}" FROM PUBLIC;

-- schema-step: GRANT
GRANT CONNECT ON DATABASE "{{database}}" TO aervium_runtime, aervium_migrator;

-- schema-step: REVOKE
REVOKE ALL ON SCHEMA public FROM PUBLIC;

-- schema-step: ALTER DEFAULT PRIVILEGES
ALTER DEFAULT PRIVILEGES FOR ROLE aervium_storage_owner REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

-- schema-step: ALTER DEFAULT PRIVILEGES
ALTER DEFAULT PRIVILEGES FOR ROLE aervium_bookkeeping_executor REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

-- schema-step: ALTER DEFAULT PRIVILEGES
ALTER DEFAULT PRIVILEGES FOR ROLE aervium_storage_owner REVOKE USAGE ON TYPES FROM PUBLIC;

-- schema-step: ALTER DEFAULT PRIVILEGES
ALTER DEFAULT PRIVILEGES FOR ROLE aervium_bookkeeping_executor REVOKE USAGE ON TYPES FROM PUBLIC;

-- schema-step: GRANT
GRANT CREATE ON DATABASE "{{database}}" TO aervium_storage_owner;

-- schema-step: SET
SET LOCAL ROLE aervium_storage_owner;

-- schema-step: CREATE SCHEMA
CREATE SCHEMA aervium_bookkeeping;

-- schema-step: CREATE SCHEMA
CREATE SCHEMA aervium_identity;

-- schema-step: CREATE SCHEMA
CREATE SCHEMA aervium_audit;

-- schema-step: CREATE SCHEMA
CREATE SCHEMA aervium_endpoint;

-- schema-step: CREATE SCHEMA
CREATE SCHEMA aervium_manifest;

-- schema-step: CREATE TABLE
CREATE TABLE aervium_bookkeeping.account_anchor (
    singleton smallint NOT NULL CHECK (singleton = 1),
    environment_id bytea NOT NULL CHECK (
        octet_length(environment_id) = 16 AND
        environment_id <> decode(repeat('00', 16), 'hex')),
    account_id bytea NOT NULL CHECK (
        octet_length(account_id) = 12 AND
        encode(account_id, 'hex') ~ '^(3[0-9]){12}$'),
    PRIMARY KEY (singleton),
    UNIQUE (environment_id, account_id)
);

-- schema-step: CREATE TABLE
CREATE TABLE aervium_bookkeeping.wrapping_key_lifetime (
    environment_id bytea NOT NULL,
    account_id bytea NOT NULL,
    wrapping_key_id bytea NOT NULL CHECK (
        octet_length(wrapping_key_id) = 16 AND
        wrapping_key_id <> decode(repeat('00', 16), 'hex')),
    lifetime_slot smallint NOT NULL CHECK (lifetime_slot BETWEEN 1 AND 4096),
    PRIMARY KEY (environment_id, account_id, wrapping_key_id),
    UNIQUE (environment_id, account_id, lifetime_slot),
    FOREIGN KEY (environment_id, account_id)
        REFERENCES aervium_bookkeeping.account_anchor (environment_id, account_id)
        ON UPDATE NO ACTION ON DELETE NO ACTION
);

-- schema-step: CREATE TABLE
CREATE TABLE aervium_bookkeeping.encryption_attempt (
    environment_id bytea NOT NULL,
    account_id bytea NOT NULL,
    wrapping_key_id bytea NOT NULL,
    attempts integer NOT NULL CHECK (attempts BETWEEN 0 AND 16777216),
    PRIMARY KEY (environment_id, account_id, wrapping_key_id),
    FOREIGN KEY (environment_id, account_id, wrapping_key_id)
        REFERENCES aervium_bookkeeping.wrapping_key_lifetime
            (environment_id, account_id, wrapping_key_id)
        ON UPDATE NO ACTION ON DELETE NO ACTION
);

-- schema-step: CREATE TABLE
CREATE TABLE aervium_bookkeeping.decision_watermark (
    environment_id bytea NOT NULL,
    account_id bytea NOT NULL,
    utc_seconds bigint NOT NULL CHECK (utc_seconds BETWEEN 0 AND 253402300799),
    nanoseconds integer NOT NULL CHECK (nanoseconds BETWEEN 0 AND 999999999),
    PRIMARY KEY (environment_id, account_id),
    FOREIGN KEY (environment_id, account_id)
        REFERENCES aervium_bookkeeping.account_anchor (environment_id, account_id)
        ON UPDATE NO ACTION ON DELETE NO ACTION
);

-- schema-step: CREATE TABLE
CREATE TABLE aervium_identity.object_lifetime (
    environment_id bytea NOT NULL,
    account_id bytea NOT NULL,
    public_id text COLLATE "C" NOT NULL,
    kind smallint NOT NULL CHECK (kind BETWEEN 1 AND 4),
    history_slot integer NOT NULL CHECK (history_slot BETWEEN 1 AND 65536),
    generation bytea NOT NULL CHECK (
        octet_length(generation) = 8 AND generation <> decode(repeat('00', 8), 'hex')),
    secret_record_id bytea,
    original_arn text COLLATE "C",
    CHECK ((kind = 1 AND public_id ~ '^AIDA[A-Z2-7]{17}$') OR
           (kind = 2 AND public_id ~ '^AROA[A-Z2-7]{17}$') OR
           (kind = 3 AND public_id ~ '^AKIA[A-Z2-7]{16}$') OR
           (kind = 4 AND public_id ~ '^ASIA[A-Z2-7]{16}$')),
    CHECK ((kind IN (1, 2) AND secret_record_id IS NULL AND original_arn IS NOT NULL
            AND octet_length(original_arn) BETWEEN 1 AND 2048) OR
           (kind IN (3, 4) AND original_arn IS NULL AND secret_record_id IS NOT NULL
            AND octet_length(secret_record_id) = 16
            AND secret_record_id <> decode(repeat('00', 16), 'hex'))),
    PRIMARY KEY (environment_id, account_id, public_id),
    UNIQUE (environment_id, account_id, public_id, kind),
    UNIQUE (environment_id, account_id, public_id, kind, original_arn),
    UNIQUE (environment_id, account_id, public_id, kind, secret_record_id),
    UNIQUE (environment_id, account_id, secret_record_id),
    UNIQUE (environment_id, account_id, generation),
    UNIQUE (environment_id, account_id, history_slot),
    FOREIGN KEY (environment_id, account_id)
        REFERENCES aervium_bookkeeping.account_anchor (environment_id, account_id)
        ON UPDATE NO ACTION ON DELETE NO ACTION
);

-- schema-step: CREATE TABLE
CREATE TABLE aervium_identity.account_state (
    environment_id bytea NOT NULL,
    account_id bytea NOT NULL,
    bootstrap_user_id text COLLATE "C" NOT NULL,
    bootstrap_kind smallint NOT NULL CHECK (bootstrap_kind = 1),
    active_wrapping_key_id bytea NOT NULL,
    allocation_floor bytea NOT NULL CHECK (octet_length(allocation_floor) = 8),
    PRIMARY KEY (environment_id, account_id),
    FOREIGN KEY (environment_id, account_id)
        REFERENCES aervium_bookkeeping.account_anchor (environment_id, account_id)
        ON UPDATE NO ACTION ON DELETE NO ACTION,
    FOREIGN KEY (environment_id, account_id, bootstrap_user_id, bootstrap_kind)
        REFERENCES aervium_identity.object_lifetime
            (environment_id, account_id, public_id, kind)
        ON UPDATE NO ACTION ON DELETE NO ACTION,
    FOREIGN KEY (environment_id, account_id, active_wrapping_key_id)
        REFERENCES aervium_bookkeeping.wrapping_key_lifetime
            (environment_id, account_id, wrapping_key_id)
        ON UPDATE NO ACTION ON DELETE NO ACTION
);

-- schema-step: CREATE TABLE
CREATE TABLE aervium_identity.live_principal (
    environment_id bytea NOT NULL,
    account_id bytea NOT NULL,
    public_id text COLLATE "C" NOT NULL,
    kind smallint NOT NULL CHECK (kind IN (1, 2)),
    live_slot smallint NOT NULL CHECK (live_slot BETWEEN 1 AND 100),
    name text COLLATE "C" NOT NULL CHECK (
        octet_length(name) BETWEEN 1 AND 64 AND name ~ '^[A-Za-z0-9_+=,.@-]+$'),
    path text COLLATE "C" NOT NULL CHECK (
        octet_length(path) BETWEEN 1 AND 512 AND path ~ '^(/|/[!-~]*/)$'),
    created_seconds bigint NOT NULL CHECK (created_seconds BETWEEN 0 AND 253402300799),
    created_nanoseconds integer NOT NULL CHECK (created_nanoseconds BETWEEN 0 AND 999999999),
    description text,
    max_session_seconds integer,
    trust_document bytea,
    trust_size integer,
    policy_contract smallint,
    binding_contract smallint,
    CHECK (description IS NULL OR
        (char_length(description) <= 1000 AND octet_length(description) <= 2000)),
    CHECK ((kind = 1 AND description IS NULL AND max_session_seconds IS NULL
            AND trust_document IS NULL AND trust_size IS NULL
            AND policy_contract IS NULL AND binding_contract IS NULL) OR
           (kind = 2 AND max_session_seconds IS NOT NULL
            AND max_session_seconds BETWEEN 3600 AND 43200
            AND trust_document IS NOT NULL AND octet_length(trust_document) BETWEEN 1 AND 262144
            AND trust_size IS NOT NULL AND trust_size BETWEEN 1 AND 2048
            AND policy_contract IS NOT NULL AND policy_contract = 1
            AND binding_contract IS NOT NULL AND binding_contract = 1)),
    PRIMARY KEY (environment_id, account_id, public_id),
    UNIQUE (environment_id, account_id, public_id, kind),
    UNIQUE (environment_id, account_id, kind, live_slot),
    FOREIGN KEY (environment_id, account_id, public_id, kind)
        REFERENCES aervium_identity.object_lifetime (environment_id, account_id, public_id, kind)
        ON UPDATE NO ACTION ON DELETE NO ACTION
);

-- schema-step: CREATE INDEX
CREATE UNIQUE INDEX live_principal_name
    ON aervium_identity.live_principal (environment_id, account_id, kind, lower(name));

-- schema-step: CREATE TABLE
CREATE TABLE aervium_identity.inline_policy (
    environment_id bytea NOT NULL,
    account_id bytea NOT NULL,
    owner_id text COLLATE "C" NOT NULL,
    owner_kind smallint NOT NULL CHECK (owner_kind IN (1, 2)),
    policy_name text COLLATE "C" NOT NULL CHECK (
        octet_length(policy_name) BETWEEN 1 AND 128 AND policy_name ~ '^[A-Za-z0-9_+=,.@-]+$'),
    policy_slot smallint NOT NULL CHECK (policy_slot BETWEEN 1 AND 10),
    document bytea NOT NULL CHECK (octet_length(document) BETWEEN 1 AND 262144),
    semantic_size integer NOT NULL CHECK (semantic_size >= 1),
    policy_contract smallint NOT NULL CHECK (policy_contract = 1),
    CHECK ((owner_kind = 1 AND semantic_size <= 2048) OR
           (owner_kind = 2 AND semantic_size <= 10240)),
    PRIMARY KEY (environment_id, account_id, owner_id, policy_name),
    UNIQUE (environment_id, account_id, owner_id, policy_slot),
    FOREIGN KEY (environment_id, account_id, owner_id, owner_kind)
        REFERENCES aervium_identity.live_principal (environment_id, account_id, public_id, kind)
        ON UPDATE NO ACTION ON DELETE NO ACTION
);

-- schema-step: CREATE TABLE
CREATE TABLE aervium_identity.trust_binding (
    environment_id bytea NOT NULL,
    account_id bytea NOT NULL,
    role_id text COLLATE "C" NOT NULL,
    role_kind smallint NOT NULL CHECK (role_kind = 2),
    statement_ordinal smallint NOT NULL CHECK (statement_ordinal BETWEEN 0 AND 63),
    principal_ordinal smallint NOT NULL CHECK (principal_ordinal BETWEEN 0 AND 2047),
    binding_slot smallint NOT NULL CHECK (binding_slot BETWEEN 1 AND 2048),
    source_arn text COLLATE "C" NOT NULL CHECK (octet_length(source_arn) BETWEEN 1 AND 2048),
    is_root boolean NOT NULL,
    user_id text COLLATE "C",
    user_kind smallint NOT NULL CHECK (user_kind = 1),
    CHECK ((is_root AND user_id IS NULL AND
            source_arn = 'arn:aws:iam::' || convert_from(account_id, 'UTF8') || ':root') OR
           (NOT is_root AND user_id IS NOT NULL)),
    PRIMARY KEY (environment_id, account_id, role_id, statement_ordinal, principal_ordinal),
    UNIQUE (environment_id, account_id, role_id, binding_slot),
    FOREIGN KEY (environment_id, account_id, role_id, role_kind)
        REFERENCES aervium_identity.live_principal (environment_id, account_id, public_id, kind)
        ON UPDATE NO ACTION ON DELETE NO ACTION,
    FOREIGN KEY (environment_id, account_id, user_id, user_kind, source_arn)
        REFERENCES aervium_identity.object_lifetime
            (environment_id, account_id, public_id, kind, original_arn)
        ON UPDATE NO ACTION ON DELETE NO ACTION
);

-- schema-step: CREATE TABLE
CREATE TABLE aervium_identity.live_credential (
    environment_id bytea NOT NULL,
    account_id bytea NOT NULL,
    public_id text COLLATE "C" NOT NULL,
    kind smallint NOT NULL CHECK (kind IN (3, 4)),
    owner_id text COLLATE "C" NOT NULL,
    owner_kind smallint NOT NULL,
    live_slot smallint NOT NULL,
    status text COLLATE "C",
    session_name text COLLATE "C",
    token_hash bytea,
    issued_seconds bigint NOT NULL CHECK (issued_seconds BETWEEN 0 AND 253402300799),
    issued_nanoseconds integer NOT NULL CHECK (issued_nanoseconds BETWEEN 0 AND 999999999),
    expires_seconds bigint,
    expires_nanoseconds integer,
    CHECK ((kind = 3 AND owner_kind = 1 AND live_slot BETWEEN 1 AND 2
            AND status IS NOT NULL AND status IN ('Active', 'Inactive')
            AND session_name IS NULL AND token_hash IS NULL
            AND expires_seconds IS NULL AND expires_nanoseconds IS NULL) OR
           (kind = 4 AND owner_kind = 2 AND live_slot BETWEEN 1 AND 1000 AND status IS NULL
            AND session_name IS NOT NULL AND octet_length(session_name) BETWEEN 2 AND 64
            AND session_name ~ '^[A-Za-z0-9_+=,.@-]+$'
            AND token_hash IS NOT NULL AND octet_length(token_hash) = 32
            AND expires_seconds IS NOT NULL AND expires_seconds BETWEEN 0 AND 253402300799
            AND expires_nanoseconds IS NOT NULL AND expires_nanoseconds = issued_nanoseconds
            AND expires_seconds - issued_seconds BETWEEN 900 AND 43200)),
    PRIMARY KEY (environment_id, account_id, public_id),
    UNIQUE (environment_id, account_id, public_id, kind),
    UNIQUE (environment_id, account_id, owner_id, kind, live_slot),
    FOREIGN KEY (environment_id, account_id, public_id, kind)
        REFERENCES aervium_identity.object_lifetime (environment_id, account_id, public_id, kind)
        ON UPDATE NO ACTION ON DELETE NO ACTION,
    FOREIGN KEY (environment_id, account_id, owner_id, owner_kind)
        REFERENCES aervium_identity.live_principal (environment_id, account_id, public_id, kind)
        ON UPDATE NO ACTION ON DELETE NO ACTION
);

-- schema-step: CREATE INDEX
CREATE UNIQUE INDEX live_session_slot
    ON aervium_identity.live_credential (environment_id, account_id, live_slot) WHERE kind = 4;

-- schema-step: CREATE TABLE
CREATE TABLE aervium_identity.credential_secret (
    environment_id bytea NOT NULL,
    account_id bytea NOT NULL,
    public_id text COLLATE "C" NOT NULL,
    kind smallint NOT NULL CHECK (kind IN (3, 4)),
    secret_record_id bytea NOT NULL,
    purpose smallint NOT NULL,
    wrapping_key_id bytea NOT NULL,
    envelope_contract smallint NOT NULL CHECK (envelope_contract = 1),
    payload_contract smallint NOT NULL CHECK (payload_contract = 1),
    envelope bytea NOT NULL CHECK (octet_length(envelope) = 106),
    CHECK ((kind = 3 AND purpose = 1) OR (kind = 4 AND purpose = 2)),
    PRIMARY KEY (environment_id, account_id, public_id),
    FOREIGN KEY (environment_id, account_id, public_id, kind)
        REFERENCES aervium_identity.live_credential (environment_id, account_id, public_id, kind)
        ON UPDATE NO ACTION ON DELETE NO ACTION,
    FOREIGN KEY (environment_id, account_id, public_id, kind, secret_record_id)
        REFERENCES aervium_identity.object_lifetime
            (environment_id, account_id, public_id, kind, secret_record_id)
        ON UPDATE NO ACTION ON DELETE NO ACTION,
    FOREIGN KEY (environment_id, account_id, wrapping_key_id)
        REFERENCES aervium_bookkeeping.wrapping_key_lifetime
            (environment_id, account_id, wrapping_key_id)
        ON UPDATE NO ACTION ON DELETE NO ACTION
);

-- schema-step: CREATE TABLE
CREATE TABLE aervium_audit.audit_event (
    environment_id bytea NOT NULL,
    account_id bytea NOT NULL,
    sequence bytea NOT NULL CHECK (
        octet_length(sequence) = 8 AND sequence <> decode(repeat('00', 8), 'hex')),
    event_id bytea NOT NULL CHECK (
        octet_length(event_id) = 16 AND event_id <> decode(repeat('00', 16), 'hex')),
    record_contract smallint NOT NULL CHECK (record_contract = 1),
    canonical_record bytea NOT NULL CHECK (
        CASE WHEN octet_length(canonical_record) BETWEEN 1 AND 2048
             THEN get_byte(canonical_record, octet_length(canonical_record) - 1) = 10
             ELSE false END),
    record_bytes integer NOT NULL CHECK (
        record_bytes = octet_length(canonical_record)),
    PRIMARY KEY (environment_id, account_id, sequence),
    UNIQUE (environment_id, account_id, event_id),
    FOREIGN KEY (environment_id, account_id)
        REFERENCES aervium_bookkeeping.account_anchor (environment_id, account_id)
        ON UPDATE NO ACTION ON DELETE NO ACTION
);

-- schema-step: CREATE TABLE
CREATE TABLE aervium_audit.export_state (
    environment_id bytea NOT NULL,
    account_id bytea NOT NULL,
    record_contract smallint NOT NULL CHECK (record_contract = 1),
    last_sequence bytea NOT NULL CHECK (octet_length(last_sequence) = 8),
    exported_through bytea NOT NULL CHECK (octet_length(exported_through) = 8),
    pending_records integer NOT NULL CHECK (pending_records BETWEEN 0 AND 10000),
    pending_bytes bigint NOT NULL CHECK (pending_bytes BETWEEN 0 AND 16777216),
    CHECK (exported_through <= last_sequence),
    PRIMARY KEY (environment_id, account_id),
    FOREIGN KEY (environment_id, account_id)
        REFERENCES aervium_bookkeeping.account_anchor (environment_id, account_id)
        ON UPDATE NO ACTION ON DELETE NO ACTION
);

-- schema-step: CREATE TABLE
CREATE TABLE aervium_endpoint.record_lifetime (
    environment_id bytea NOT NULL,
    account_id bytea NOT NULL,
    secret_record_id bytea NOT NULL CHECK (
        octet_length(secret_record_id) = 16 AND
        secret_record_id <> decode(repeat('00', 16), 'hex')),
    purpose smallint NOT NULL CHECK (purpose IN (3, 4, 5)),
    history_slot smallint NOT NULL CHECK (history_slot BETWEEN 1 AND 4096),
    PRIMARY KEY (environment_id, account_id, secret_record_id),
    UNIQUE (environment_id, account_id, secret_record_id, purpose),
    UNIQUE (environment_id, account_id, history_slot),
    FOREIGN KEY (environment_id, account_id)
        REFERENCES aervium_bookkeeping.account_anchor (environment_id, account_id)
        ON UPDATE NO ACTION ON DELETE NO ACTION
);

-- schema-step: CREATE TABLE
CREATE TABLE aervium_endpoint.certificate (
    environment_id bytea NOT NULL,
    account_id bytea NOT NULL,
    secret_record_id bytea NOT NULL,
    purpose smallint NOT NULL CHECK (purpose IN (3, 4)),
    issuer_record_id bytea NOT NULL,
    issuer_purpose smallint NOT NULL CHECK (issuer_purpose = 3),
    certificate_contract smallint NOT NULL CHECK (certificate_contract = 1),
    der bytea NOT NULL CHECK (octet_length(der) BETWEEN 1 AND 8192),
    der_sha256 bytea NOT NULL CHECK (octet_length(der_sha256) = 32),
    serial bytea NOT NULL CHECK (
        octet_length(serial) = 16 AND serial <> decode(repeat('00', 16), 'hex')),
    issued_seconds bigint NOT NULL CHECK (issued_seconds BETWEEN 0 AND 253402300799),
    issued_nanoseconds integer NOT NULL CHECK (issued_nanoseconds BETWEEN 0 AND 999999999),
    not_before_seconds bigint NOT NULL CHECK (not_before_seconds BETWEEN 0 AND 253402300799),
    not_after_seconds bigint NOT NULL CHECK (not_after_seconds BETWEEN 0 AND 253402300799),
    CHECK (not_before_seconds = issued_seconds),
    CHECK ((purpose = 3 AND issuer_record_id = secret_record_id AND
            not_after_seconds = not_before_seconds + 31536000) OR
           (purpose = 4 AND issuer_record_id <> secret_record_id AND
            not_after_seconds = not_before_seconds + 2592000)),
    PRIMARY KEY (environment_id, account_id, secret_record_id),
    UNIQUE (environment_id, account_id, secret_record_id, purpose),
    UNIQUE (environment_id, account_id, secret_record_id, purpose, issuer_record_id),
    UNIQUE (environment_id, account_id, issuer_record_id, serial),
    UNIQUE (environment_id, account_id, der_sha256),
    FOREIGN KEY (environment_id, account_id, secret_record_id, purpose)
        REFERENCES aervium_endpoint.record_lifetime
            (environment_id, account_id, secret_record_id, purpose)
        ON UPDATE NO ACTION ON DELETE NO ACTION,
    FOREIGN KEY (environment_id, account_id, issuer_record_id, issuer_purpose)
        REFERENCES aervium_endpoint.certificate
            (environment_id, account_id, secret_record_id, purpose)
        ON UPDATE NO ACTION ON DELETE NO ACTION
);

-- schema-step: CREATE TABLE
CREATE TABLE aervium_endpoint.live_secret (
    environment_id bytea NOT NULL,
    account_id bytea NOT NULL,
    secret_record_id bytea NOT NULL,
    purpose smallint NOT NULL CHECK (purpose IN (3, 4, 5)),
    live_slot smallint NOT NULL CHECK (live_slot IN (1, 2)),
    wrapping_key_id bytea NOT NULL,
    envelope_contract smallint NOT NULL CHECK (envelope_contract = 1),
    payload_contract smallint NOT NULL CHECK (payload_contract = 1),
    envelope bytea NOT NULL,
    CHECK ((purpose IN (3, 4) AND octet_length(envelope) BETWEEN 77 AND 4172) OR
           (purpose = 5 AND octet_length(envelope) = 108)),
    PRIMARY KEY (environment_id, account_id, secret_record_id),
    UNIQUE (environment_id, account_id, secret_record_id, purpose),
    UNIQUE (environment_id, account_id, purpose, live_slot),
    FOREIGN KEY (environment_id, account_id, secret_record_id, purpose)
        REFERENCES aervium_endpoint.record_lifetime
            (environment_id, account_id, secret_record_id, purpose)
        ON UPDATE NO ACTION ON DELETE NO ACTION,
    FOREIGN KEY (environment_id, account_id, wrapping_key_id)
        REFERENCES aervium_bookkeeping.wrapping_key_lifetime
            (environment_id, account_id, wrapping_key_id)
        ON UPDATE NO ACTION ON DELETE NO ACTION
);

-- schema-step: CREATE TABLE
CREATE TABLE aervium_endpoint.active_state (
    environment_id bytea NOT NULL,
    account_id bytea NOT NULL,
    certificate_contract smallint NOT NULL CHECK (certificate_contract = 1),
    cursor_contract smallint NOT NULL CHECK (cursor_contract = 1),
    ca_record_id bytea NOT NULL,
    ca_purpose smallint NOT NULL CHECK (ca_purpose = 3),
    leaf_record_id bytea NOT NULL,
    leaf_purpose smallint NOT NULL CHECK (leaf_purpose = 4),
    cursor_record_id bytea NOT NULL,
    cursor_purpose smallint NOT NULL CHECK (cursor_purpose = 5),
    PRIMARY KEY (environment_id, account_id),
    FOREIGN KEY (environment_id, account_id)
        REFERENCES aervium_bookkeeping.account_anchor (environment_id, account_id)
        ON UPDATE NO ACTION ON DELETE NO ACTION,
    FOREIGN KEY (environment_id, account_id, ca_record_id, ca_purpose)
        REFERENCES aervium_endpoint.live_secret
            (environment_id, account_id, secret_record_id, purpose)
        ON UPDATE NO ACTION ON DELETE NO ACTION,
    FOREIGN KEY (environment_id, account_id, leaf_record_id, leaf_purpose)
        REFERENCES aervium_endpoint.live_secret
            (environment_id, account_id, secret_record_id, purpose)
        ON UPDATE NO ACTION ON DELETE NO ACTION,
    FOREIGN KEY (environment_id, account_id, cursor_record_id, cursor_purpose)
        REFERENCES aervium_endpoint.live_secret
            (environment_id, account_id, secret_record_id, purpose)
        ON UPDATE NO ACTION ON DELETE NO ACTION,
    FOREIGN KEY (environment_id, account_id, ca_record_id, ca_purpose)
        REFERENCES aervium_endpoint.certificate
            (environment_id, account_id, secret_record_id, purpose)
        ON UPDATE NO ACTION ON DELETE NO ACTION,
    FOREIGN KEY (environment_id, account_id, leaf_record_id, leaf_purpose, ca_record_id)
        REFERENCES aervium_endpoint.certificate
            (environment_id, account_id, secret_record_id, purpose, issuer_record_id)
        ON UPDATE NO ACTION ON DELETE NO ACTION
);

-- schema-step: CREATE TABLE
CREATE TABLE aervium_manifest.installation (
    singleton smallint PRIMARY KEY CHECK (singleton = 1),
    schema_contract smallint NOT NULL CHECK (schema_contract = 1),
    source_inventory_contract smallint NOT NULL CHECK (source_inventory_contract = 1),
    catalog_contract smallint NOT NULL CHECK (catalog_contract = 1),
    config_contract smallint NOT NULL CHECK (config_contract = 1),
    key_file_contract smallint NOT NULL CHECK (key_file_contract = 1),
    envelope_contract smallint NOT NULL CHECK (envelope_contract = 1),
    payload_contract smallint NOT NULL CHECK (payload_contract = 1),
    policy_contract smallint NOT NULL CHECK (policy_contract = 1),
    binding_contract smallint NOT NULL CHECK (binding_contract = 1),
    reservation_contract smallint NOT NULL CHECK (reservation_contract = 1),
    time_contract smallint NOT NULL CHECK (time_contract = 1),
    audit_contract smallint NOT NULL CHECK (audit_contract = 1),
    certificate_contract smallint NOT NULL CHECK (certificate_contract = 1),
    cursor_contract smallint NOT NULL CHECK (cursor_contract = 1),
    source_inventory_sha256 bytea NOT NULL CHECK (octet_length(source_inventory_sha256) = 32)
);

-- schema-step: GRANT
GRANT USAGE ON SCHEMA aervium_bookkeeping TO aervium_bookkeeping_executor;

-- schema-step: GRANT
GRANT SELECT ON aervium_bookkeeping.encryption_attempt, aervium_bookkeeping.decision_watermark TO aervium_bookkeeping_executor;

-- schema-step: GRANT
GRANT UPDATE (attempts) ON aervium_bookkeeping.encryption_attempt TO aervium_bookkeeping_executor;

-- schema-step: GRANT
GRANT UPDATE (utc_seconds, nanoseconds) ON aervium_bookkeeping.decision_watermark TO aervium_bookkeeping_executor;

-- schema-step: GRANT
GRANT CREATE ON SCHEMA aervium_bookkeeping TO aervium_bookkeeping_executor;

-- schema-step: RESET
RESET ROLE;

-- schema-step: SET
SET LOCAL ROLE aervium_bookkeeping_executor;

-- schema-step: CREATE FUNCTION
CREATE FUNCTION aervium_bookkeeping.reserve_attempt(
    bytea, bytea, bytea)
RETURNS TABLE (environment_id bytea, account_id bytea,
               wrapping_key_id bytea, ordinal integer)
LANGUAGE sql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path = pg_catalog, pg_temp
AS $body$
    UPDATE aervium_bookkeeping.encryption_attempt AS a
       SET attempts = a.attempts + 1
     WHERE a.environment_id = $1 AND a.account_id = $2
       AND a.wrapping_key_id = $3 AND a.attempts < 16777216
    RETURNING a.environment_id, a.account_id, a.wrapping_key_id, a.attempts;
$body$;

-- schema-step: REVOKE
REVOKE ALL ON FUNCTION aervium_bookkeeping.reserve_attempt(bytea,bytea,bytea) FROM PUBLIC;

-- schema-step: GRANT
GRANT EXECUTE ON FUNCTION aervium_bookkeeping.reserve_attempt(bytea,bytea,bytea) TO aervium_runtime, aervium_migrator;

-- schema-step: CREATE FUNCTION
CREATE FUNCTION aervium_bookkeeping.advance_time(
    bytea, bytea, bigint, integer)
RETURNS TABLE (environment_id bytea, account_id bytea,
               utc_seconds bigint, nanoseconds integer)
LANGUAGE sql VOLATILE STRICT SECURITY DEFINER PARALLEL UNSAFE
SET search_path = pg_catalog, pg_temp
AS $body$
    UPDATE aervium_bookkeeping.decision_watermark AS w
       SET utc_seconds = $3, nanoseconds = $4
     WHERE w.environment_id = $1 AND w.account_id = $2
       AND $3 BETWEEN 0 AND 253402300799
       AND $4 BETWEEN 0 AND 999999999
       AND (w.utc_seconds, w.nanoseconds) <= ($3, $4)
    RETURNING w.environment_id, w.account_id, w.utc_seconds, w.nanoseconds;
$body$;

-- schema-step: REVOKE
REVOKE ALL ON FUNCTION aervium_bookkeeping.advance_time(bytea,bytea,bigint,integer) FROM PUBLIC;

-- schema-step: GRANT
GRANT EXECUTE ON FUNCTION aervium_bookkeeping.advance_time(bytea,bytea,bigint,integer) TO aervium_runtime, aervium_migrator;

-- schema-step: RESET
RESET ROLE;

-- schema-step: SET
SET LOCAL ROLE aervium_storage_owner;

-- schema-step: REVOKE
REVOKE CREATE ON SCHEMA aervium_bookkeeping FROM aervium_bookkeeping_executor;

-- schema-step: REVOKE
REVOKE ALL ON SCHEMA aervium_bookkeeping FROM PUBLIC;

-- schema-step: GRANT
GRANT USAGE ON SCHEMA aervium_bookkeeping TO aervium_runtime, aervium_migrator;

-- schema-step: REVOKE
REVOKE ALL ON SCHEMA aervium_identity FROM PUBLIC;

-- schema-step: GRANT
GRANT USAGE ON SCHEMA aervium_identity TO aervium_runtime, aervium_migrator;

-- schema-step: REVOKE
REVOKE ALL ON SCHEMA aervium_audit FROM PUBLIC;

-- schema-step: GRANT
GRANT USAGE ON SCHEMA aervium_audit TO aervium_runtime, aervium_migrator;

-- schema-step: REVOKE
REVOKE ALL ON SCHEMA aervium_endpoint FROM PUBLIC;

-- schema-step: GRANT
GRANT USAGE ON SCHEMA aervium_endpoint TO aervium_runtime, aervium_migrator;

-- schema-step: REVOKE
REVOKE ALL ON SCHEMA aervium_manifest FROM PUBLIC;

-- schema-step: GRANT
GRANT USAGE ON SCHEMA aervium_manifest TO aervium_runtime, aervium_migrator;

-- schema-step: REVOKE
REVOKE ALL ON TABLE aervium_bookkeeping.account_anchor FROM PUBLIC;

-- schema-step: REVOKE
REVOKE USAGE ON TYPE aervium_bookkeeping.account_anchor FROM PUBLIC;

-- schema-step: GRANT
GRANT SELECT ON aervium_bookkeeping.account_anchor TO aervium_runtime;

-- schema-step: GRANT
GRANT UPDATE (singleton) ON aervium_bookkeeping.account_anchor TO aervium_runtime;

-- schema-step: GRANT
GRANT SELECT, INSERT ON aervium_bookkeeping.account_anchor TO aervium_migrator;

-- schema-step: GRANT
GRANT UPDATE (singleton) ON aervium_bookkeeping.account_anchor TO aervium_migrator;

-- schema-step: REVOKE
REVOKE ALL ON TABLE aervium_bookkeeping.wrapping_key_lifetime FROM PUBLIC;

-- schema-step: REVOKE
REVOKE USAGE ON TYPE aervium_bookkeeping.wrapping_key_lifetime FROM PUBLIC;

-- schema-step: GRANT
GRANT SELECT ON aervium_bookkeeping.wrapping_key_lifetime TO aervium_runtime;

-- schema-step: GRANT
GRANT SELECT, INSERT ON aervium_bookkeeping.wrapping_key_lifetime TO aervium_migrator;

-- schema-step: REVOKE
REVOKE ALL ON TABLE aervium_bookkeeping.encryption_attempt FROM PUBLIC;

-- schema-step: REVOKE
REVOKE USAGE ON TYPE aervium_bookkeeping.encryption_attempt FROM PUBLIC;

-- schema-step: GRANT
GRANT SELECT ON aervium_bookkeeping.encryption_attempt TO aervium_runtime;

-- schema-step: GRANT
GRANT SELECT, INSERT ON aervium_bookkeeping.encryption_attempt TO aervium_migrator;

-- schema-step: REVOKE
REVOKE ALL ON TABLE aervium_bookkeeping.decision_watermark FROM PUBLIC;

-- schema-step: REVOKE
REVOKE USAGE ON TYPE aervium_bookkeeping.decision_watermark FROM PUBLIC;

-- schema-step: GRANT
GRANT SELECT ON aervium_bookkeeping.decision_watermark TO aervium_runtime;

-- schema-step: GRANT
GRANT SELECT, INSERT ON aervium_bookkeeping.decision_watermark TO aervium_migrator;

-- schema-step: REVOKE
REVOKE ALL ON TABLE aervium_identity.object_lifetime FROM PUBLIC;

-- schema-step: REVOKE
REVOKE USAGE ON TYPE aervium_identity.object_lifetime FROM PUBLIC;

-- schema-step: GRANT
GRANT SELECT, INSERT ON aervium_identity.object_lifetime TO aervium_runtime;

-- schema-step: GRANT
GRANT SELECT, INSERT ON aervium_identity.object_lifetime TO aervium_migrator;

-- schema-step: REVOKE
REVOKE ALL ON TABLE aervium_identity.account_state FROM PUBLIC;

-- schema-step: REVOKE
REVOKE USAGE ON TYPE aervium_identity.account_state FROM PUBLIC;

-- schema-step: GRANT
GRANT SELECT ON aervium_identity.account_state TO aervium_runtime;

-- schema-step: GRANT
GRANT UPDATE (allocation_floor) ON aervium_identity.account_state TO aervium_runtime;

-- schema-step: GRANT
GRANT SELECT, INSERT ON aervium_identity.account_state TO aervium_migrator;

-- schema-step: GRANT
GRANT UPDATE (allocation_floor, active_wrapping_key_id) ON aervium_identity.account_state TO aervium_migrator;

-- schema-step: REVOKE
REVOKE ALL ON TABLE aervium_identity.live_principal FROM PUBLIC;

-- schema-step: REVOKE
REVOKE USAGE ON TYPE aervium_identity.live_principal FROM PUBLIC;

-- schema-step: GRANT
GRANT SELECT, INSERT, DELETE ON aervium_identity.live_principal TO aervium_runtime;

-- schema-step: GRANT
GRANT UPDATE (trust_document, trust_size, policy_contract, binding_contract) ON aervium_identity.live_principal TO aervium_runtime;

-- schema-step: GRANT
GRANT SELECT, INSERT, DELETE ON aervium_identity.live_principal TO aervium_migrator;

-- schema-step: GRANT
GRANT UPDATE (trust_document, trust_size, policy_contract, binding_contract) ON aervium_identity.live_principal TO aervium_migrator;

-- schema-step: REVOKE
REVOKE ALL ON TABLE aervium_identity.inline_policy FROM PUBLIC;

-- schema-step: REVOKE
REVOKE USAGE ON TYPE aervium_identity.inline_policy FROM PUBLIC;

-- schema-step: GRANT
GRANT SELECT, INSERT, DELETE ON aervium_identity.inline_policy TO aervium_runtime;

-- schema-step: GRANT
GRANT UPDATE (document, semantic_size, policy_contract) ON aervium_identity.inline_policy TO aervium_runtime;

-- schema-step: GRANT
GRANT SELECT, INSERT, DELETE ON aervium_identity.inline_policy TO aervium_migrator;

-- schema-step: GRANT
GRANT UPDATE (document, semantic_size, policy_contract) ON aervium_identity.inline_policy TO aervium_migrator;

-- schema-step: REVOKE
REVOKE ALL ON TABLE aervium_identity.trust_binding FROM PUBLIC;

-- schema-step: REVOKE
REVOKE USAGE ON TYPE aervium_identity.trust_binding FROM PUBLIC;

-- schema-step: GRANT
GRANT SELECT, INSERT, DELETE ON aervium_identity.trust_binding TO aervium_runtime;

-- schema-step: GRANT
GRANT SELECT, INSERT, DELETE ON aervium_identity.trust_binding TO aervium_migrator;

-- schema-step: REVOKE
REVOKE ALL ON TABLE aervium_identity.live_credential FROM PUBLIC;

-- schema-step: REVOKE
REVOKE USAGE ON TYPE aervium_identity.live_credential FROM PUBLIC;

-- schema-step: GRANT
GRANT SELECT, INSERT, DELETE ON aervium_identity.live_credential TO aervium_runtime;

-- schema-step: GRANT
GRANT UPDATE (status) ON aervium_identity.live_credential TO aervium_runtime;

-- schema-step: GRANT
GRANT SELECT, INSERT, DELETE ON aervium_identity.live_credential TO aervium_migrator;

-- schema-step: GRANT
GRANT UPDATE (status) ON aervium_identity.live_credential TO aervium_migrator;

-- schema-step: REVOKE
REVOKE ALL ON TABLE aervium_identity.credential_secret FROM PUBLIC;

-- schema-step: REVOKE
REVOKE USAGE ON TYPE aervium_identity.credential_secret FROM PUBLIC;

-- schema-step: GRANT
GRANT SELECT, INSERT, DELETE ON aervium_identity.credential_secret TO aervium_runtime;

-- schema-step: GRANT
GRANT SELECT, INSERT, DELETE ON aervium_identity.credential_secret TO aervium_migrator;

-- schema-step: GRANT
GRANT UPDATE (wrapping_key_id, envelope) ON aervium_identity.credential_secret TO aervium_migrator;

-- schema-step: REVOKE
REVOKE ALL ON TABLE aervium_audit.audit_event FROM PUBLIC;

-- schema-step: REVOKE
REVOKE USAGE ON TYPE aervium_audit.audit_event FROM PUBLIC;

-- schema-step: GRANT
GRANT SELECT, INSERT ON aervium_audit.audit_event TO aervium_runtime;

-- schema-step: GRANT
GRANT SELECT, INSERT ON aervium_audit.audit_event TO aervium_migrator;

-- schema-step: REVOKE
REVOKE ALL ON TABLE aervium_audit.export_state FROM PUBLIC;

-- schema-step: REVOKE
REVOKE USAGE ON TYPE aervium_audit.export_state FROM PUBLIC;

-- schema-step: GRANT
GRANT SELECT ON aervium_audit.export_state TO aervium_runtime;

-- schema-step: GRANT
GRANT UPDATE (last_sequence, exported_through, pending_records, pending_bytes) ON aervium_audit.export_state TO aervium_runtime;

-- schema-step: GRANT
GRANT SELECT, INSERT ON aervium_audit.export_state TO aervium_migrator;

-- schema-step: GRANT
GRANT UPDATE (last_sequence, exported_through, pending_records, pending_bytes) ON aervium_audit.export_state TO aervium_migrator;

-- schema-step: REVOKE
REVOKE ALL ON TABLE aervium_endpoint.record_lifetime FROM PUBLIC;

-- schema-step: REVOKE
REVOKE USAGE ON TYPE aervium_endpoint.record_lifetime FROM PUBLIC;

-- schema-step: GRANT
GRANT SELECT ON aervium_endpoint.record_lifetime TO aervium_runtime;

-- schema-step: GRANT
GRANT SELECT, INSERT ON aervium_endpoint.record_lifetime TO aervium_migrator;

-- schema-step: REVOKE
REVOKE ALL ON TABLE aervium_endpoint.certificate FROM PUBLIC;

-- schema-step: REVOKE
REVOKE USAGE ON TYPE aervium_endpoint.certificate FROM PUBLIC;

-- schema-step: GRANT
GRANT SELECT ON aervium_endpoint.certificate TO aervium_runtime;

-- schema-step: GRANT
GRANT SELECT, INSERT ON aervium_endpoint.certificate TO aervium_migrator;

-- schema-step: REVOKE
REVOKE ALL ON TABLE aervium_endpoint.live_secret FROM PUBLIC;

-- schema-step: REVOKE
REVOKE USAGE ON TYPE aervium_endpoint.live_secret FROM PUBLIC;

-- schema-step: GRANT
GRANT SELECT ON aervium_endpoint.live_secret TO aervium_runtime;

-- schema-step: GRANT
GRANT SELECT, INSERT, DELETE ON aervium_endpoint.live_secret TO aervium_migrator;

-- schema-step: GRANT
GRANT UPDATE (wrapping_key_id, envelope) ON aervium_endpoint.live_secret TO aervium_migrator;

-- schema-step: REVOKE
REVOKE ALL ON TABLE aervium_endpoint.active_state FROM PUBLIC;

-- schema-step: REVOKE
REVOKE USAGE ON TYPE aervium_endpoint.active_state FROM PUBLIC;

-- schema-step: GRANT
GRANT SELECT ON aervium_endpoint.active_state TO aervium_runtime;

-- schema-step: GRANT
GRANT SELECT, INSERT ON aervium_endpoint.active_state TO aervium_migrator;

-- schema-step: GRANT
GRANT UPDATE (ca_record_id, leaf_record_id, cursor_record_id) ON aervium_endpoint.active_state TO aervium_migrator;

-- schema-step: REVOKE
REVOKE ALL ON TABLE aervium_manifest.installation FROM PUBLIC;

-- schema-step: REVOKE
REVOKE USAGE ON TYPE aervium_manifest.installation FROM PUBLIC;

-- schema-step: GRANT
GRANT SELECT ON aervium_manifest.installation TO aervium_runtime;

-- schema-step: GRANT
GRANT SELECT ON aervium_manifest.installation TO aervium_migrator;

-- schema-step: INSERT 0 1
INSERT INTO aervium_manifest.installation (singleton, schema_contract, source_inventory_contract, catalog_contract, config_contract, key_file_contract, envelope_contract, payload_contract, policy_contract, binding_contract, reservation_contract, time_contract, audit_contract, certificate_contract, cursor_contract, source_inventory_sha256) VALUES (1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, decode('3dc3fc8cf89d01876cbb688bd6e4e9fc52238e06e62299fb03b54b23490090d8', 'hex'));

-- schema-step: RESET
RESET ROLE;

-- schema-step: REVOKE
REVOKE CREATE ON DATABASE "{{database}}" FROM aervium_storage_owner;
