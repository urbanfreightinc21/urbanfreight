-- Run once against the private D1 database. No applicant data in Git.
CREATE TABLE IF NOT EXISTS applications (
 id TEXT PRIMARY KEY,
 created_at TEXT NOT NULL,
 updated_at TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'New',
 kind TEXT NOT NULL CHECK(kind IN ('interest','full')),
 encrypted_payload TEXT NOT NULL,
 application_version TEXT NOT NULL,
 notification_state TEXT NOT NULL DEFAULT 'pending'
);
CREATE TABLE IF NOT EXISTS documents (
 id TEXT PRIMARY KEY,
 application_id TEXT NOT NULL REFERENCES applications(id),
 category TEXT NOT NULL,
 object_key TEXT NOT NULL UNIQUE,
 created_at TEXT NOT NULL,
 byte_count INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS documents_application ON documents(application_id);
CREATE INDEX IF NOT EXISTS applications_created ON applications(created_at);
CREATE TABLE IF NOT EXISTS audit_events (
 id TEXT PRIMARY KEY,
 application_id TEXT REFERENCES applications(id),
 actor TEXT NOT NULL,
 action TEXT NOT NULL,
 created_at TEXT NOT NULL
);
