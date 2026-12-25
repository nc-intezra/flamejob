-- The size of a job's whole search, in hashcat's keyspace units, written when the
-- job starts. Chunks are created as machines take them, so the rows in `tasks` say
-- how much has been handed out, not how much there is. NULL for jobs that started
-- before this column existed: their progress is worked out from their chunks, as before.
ALTER TABLE jobs ADD COLUMN total_keyspace bigint;
