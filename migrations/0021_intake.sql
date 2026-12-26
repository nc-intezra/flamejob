-- Keys that may only send things in (POST /intake/...).
ALTER TABLE api_keys DROP CONSTRAINT api_keys_scope_check;
ALTER TABLE api_keys ADD CONSTRAINT api_keys_scope_check
  CHECK (scope IN ('full', 'status', 'results', 'submit'));

-- What an Idempotency-Key already produced, so a sender that did not hear the answer
-- can repeat the request without a second hashlist or job.
CREATE TABLE intake_receipts (
  user_id        uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  key            text NOT NULL,
  hashlist_id    uuid NOT NULL REFERENCES hashlists(id) ON DELETE CASCADE,
  -- Set once the job exists. No foreign key: archiving deletes the row in `jobs`.
  job_id         uuid,
  -- When a request began starting the job, so two retries do not both start one.
  job_claimed_at timestamptz,
  created_at     timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, key)
);
CREATE INDEX ix_intake_receipts_created ON intake_receipts (created_at);

-- Looks up whether a hash was already cracked in any hashlist. A digest, because
-- some hashes (Kerberos tickets) are longer than an index entry may be.
CREATE INDEX ix_hashes_known ON hashes (hashtextextended(lower(hash), 0)) WHERE plain IS NOT NULL;
