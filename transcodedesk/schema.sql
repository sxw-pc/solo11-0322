CREATE TABLE IF NOT EXISTS command_journal (
    position INTEGER PRIMARY KEY,
    previous TEXT NOT NULL,
    operation TEXT NOT NULL,
    input TEXT NOT NULL,
    outcome TEXT NOT NULL,
    digest TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_seal (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    position INTEGER NOT NULL,
    head TEXT NOT NULL
);
INSERT OR IGNORE INTO audit_seal VALUES(1,0,'0000000000000000000000000000000000000000000000000000000000000000');
CREATE TABLE IF NOT EXISTS profiles (
    id TEXT PRIMARY KEY, owner TEXT NOT NULL,
    source_unit TEXT NOT NULL, target_unit TEXT NOT NULL,
    source_epoch INTEGER NOT NULL, target_epoch INTEGER NOT NULL,
    source_tick INTEGER NOT NULL, target_tick INTEGER NOT NULL,
    rounding TEXT NOT NULL CHECK(rounding IN ('floor','ceil','nearest_even')),
    target_min INTEGER NOT NULL, target_max INTEGER NOT NULL CHECK(target_max>=target_min)
);
CREATE TABLE IF NOT EXISTS enum_codes (
    profile TEXT NOT NULL REFERENCES profiles(id), source TEXT NOT NULL, target TEXT NOT NULL,
    representative INTEGER NOT NULL CHECK(representative IN (0,1)), PRIMARY KEY(profile,source)
);
CREATE UNIQUE INDEX IF NOT EXISTS one_rep ON enum_codes(profile,target) WHERE representative=1;
CREATE TABLE IF NOT EXISTS transcodes (
    id TEXT PRIMARY KEY, profile TEXT NOT NULL REFERENCES profiles(id),
    original_hash TEXT NOT NULL, encoded TEXT NOT NULL, encoded_hash TEXT NOT NULL,
    native_reverse TEXT, native_exact INTEGER NOT NULL CHECK(native_exact IN (0,1)),
    risk TEXT NOT NULL CHECK(risk IN ('normal','high'))
);
CREATE TABLE IF NOT EXISTS loss_axes (
    transcode TEXT NOT NULL REFERENCES transcodes(id), axis TEXT NOT NULL,
    signed_error TEXT NOT NULL, magnitude TEXT NOT NULL, unit TEXT NOT NULL,
    PRIMARY KEY(transcode,axis)
);
CREATE TABLE IF NOT EXISTS vaults (
    id TEXT PRIMARY KEY, steward TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS witnesses (
    id TEXT PRIMARY KEY, vault TEXT NOT NULL REFERENCES vaults(id), subject TEXT NOT NULL,
    profile TEXT NOT NULL, source TEXT NOT NULL, encoded TEXT NOT NULL, seal TEXT NOT NULL,
    revoked_reason TEXT
);
CREATE TABLE IF NOT EXISTS witness_grants (
    witness TEXT NOT NULL REFERENCES witnesses(id), recipient TEXT NOT NULL,
    PRIMARY KEY(witness,recipient)
);
CREATE TABLE IF NOT EXISTS policies (
    id TEXT PRIMARY KEY, owner TEXT NOT NULL, reviewer TEXT NOT NULL CHECK(owner<>reviewer),
    pressure_max TEXT NOT NULL, time_max INTEGER NOT NULL CHECK(time_max>=0), enum_max INTEGER NOT NULL CHECK(enum_max>=0),
    direction TEXT NOT NULL, roundtrip TEXT NOT NULL, profile TEXT
);
CREATE TABLE IF NOT EXISTS review_cases (
    id TEXT PRIMARY KEY, policy TEXT NOT NULL REFERENCES policies(id), transcode TEXT REFERENCES transcodes(id),
    source_report TEXT, risk TEXT NOT NULL, phase TEXT NOT NULL CHECK(phase IN ('pending','held','accepted','rejected')),
    CHECK((transcode IS NULL) <> (source_report IS NULL))
);
CREATE TABLE IF NOT EXISTS assessment_axes (
    review_case TEXT NOT NULL REFERENCES review_cases(id), axis TEXT NOT NULL,
    signed_error TEXT NOT NULL, magnitude TEXT NOT NULL, unit TEXT NOT NULL,
    PRIMARY KEY(review_case,axis)
);
CREATE TABLE IF NOT EXISTS verdicts (
    review_case TEXT NOT NULL REFERENCES review_cases(id), number INTEGER NOT NULL, verdict TEXT NOT NULL,
    actor TEXT NOT NULL, witness TEXT REFERENCES witnesses(id), evidence_seal TEXT, detail TEXT NOT NULL,
    PRIMARY KEY(review_case,number)
);
