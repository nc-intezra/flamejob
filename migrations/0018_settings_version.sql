-- flamejob — optimistic locking for the single-row settings.
--
-- `site_settings` and `directory_config` are singleton rows that several admins
-- can have open in the dashboard at once. A save used to overwrite the whole
-- row unconditionally, so the last save silently discarded a colleague's edit.
--
-- `version` counts the changes admins make to a row (it goes up whenever
-- `updated_at`/`updated_by` are set). A client sends back the version it
-- loaded; the server applies the change only if the row is still at that
-- version, and answers 409 otherwise. Existing rows start at 1.
ALTER TABLE site_settings
  ADD COLUMN version bigint NOT NULL DEFAULT 1;

ALTER TABLE directory_config
  ADD COLUMN version bigint NOT NULL DEFAULT 1;
