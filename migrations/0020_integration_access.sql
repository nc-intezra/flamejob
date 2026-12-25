-- Limited API keys, for programs that need one thing: 'status' reads job status (a
-- chat assistant), 'results' collects found passwords (a data pipeline). 'full' is
-- what every key was before: everything its owner's roles allow.
ALTER TABLE api_keys
  ADD COLUMN scope text NOT NULL DEFAULT 'full' CHECK (scope IN ('full', 'status', 'results')),
  -- Only for limited keys: may they see hashlists marked sensitive?
  ADD COLUMN include_sensitive boolean NOT NULL DEFAULT false;

-- GET /results/feed reads found passwords in the order they were found.
CREATE INDEX ix_hashes_found ON hashes (cracked_at, id) WHERE plain IS NOT NULL;
