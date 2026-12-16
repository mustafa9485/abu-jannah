CREATE TABLE IF NOT EXISTS participants (
    id BIGSERIAL PRIMARY KEY,
    session_id VARCHAR(64) UNIQUE NOT NULL,
    full_name VARCHAR(200) NOT NULL,
    neighborhood VARCHAR(150) NOT NULL,
    city VARCHAR(150) NOT NULL,
    governorate VARCHAR(150) NOT NULL,
    country VARCHAR(100) NOT NULL,
    photo_key TEXT,
    data_consent BOOLEAN NOT NULL DEFAULT FALSE,
    data_consent_at TIMESTAMPTZ,
    location_consent BOOLEAN NOT NULL DEFAULT FALSE,
    location_consent_at TIMESTAMPTZ,
    location_sharing_active BOOLEAN NOT NULL DEFAULT FALSE,
    registered_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_location_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS location_history (
    id BIGSERIAL PRIMARY KEY,
    participant_id BIGINT NOT NULL REFERENCES participants(id) ON DELETE CASCADE,
    latitude DOUBLE PRECISION NOT NULL,
    longitude DOUBLE PRECISION NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_location_history_participant_time
ON location_history(participant_id, recorded_at DESC);

ALTER TABLE participants
ADD COLUMN IF NOT EXISTS photo_data BYTEA;

ALTER TABLE participants
ADD COLUMN IF NOT EXISTS photo_mime VARCHAR(50);

ALTER TABLE participants
ADD COLUMN IF NOT EXISTS photo_size INTEGER;

CREATE TABLE IF NOT EXISTS raffle_sessions (
    id VARCHAR(64) PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    sharing_active BOOLEAN NOT NULL DEFAULT FALSE,
    last_seen_at TIMESTAMPTZ
);

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'participants_session_id_fk'
    ) THEN
        ALTER TABLE participants
        ADD CONSTRAINT participants_session_id_fk
        FOREIGN KEY (session_id)
        REFERENCES raffle_sessions(id)
        ON DELETE CASCADE;
    END IF;
END $$;

ALTER TABLE raffle_sessions
ADD COLUMN IF NOT EXISTS location_consent BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE raffle_sessions
ADD COLUMN IF NOT EXISTS location_consent_at TIMESTAMPTZ;

CREATE TABLE IF NOT EXISTS session_location_history (
    id BIGSERIAL PRIMARY KEY,
    session_id VARCHAR(64) NOT NULL
        REFERENCES raffle_sessions(id) ON DELETE CASCADE,
    latitude DOUBLE PRECISION NOT NULL,
    longitude DOUBLE PRECISION NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_session_location_history_time
ON session_location_history(session_id, recorded_at DESC);
