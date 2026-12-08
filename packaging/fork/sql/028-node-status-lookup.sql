-- Run once with psql against the Axottle Engine database, in autocommit mode.
-- Health and inventory readers repeatedly resolve a Remnawave node within its connection.
\set ON_ERROR_STOP on
SET lock_timeout = '3s';
SET statement_timeout = '2min';

CREATE INDEX CONCURRENTLY IF NOT EXISTS axottle_fork_rw_node_lookup
    ON public.remnawave_nodes_snapshot (remnawave_node_id, connection_id)
    INCLUDE (status);

-- A canceled concurrent build can leave an unusable index under the same name.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_index
        WHERE indexrelid = 'public.axottle_fork_rw_node_lookup'::regclass
          AND indrelid = 'public.remnawave_nodes_snapshot'::regclass
          AND indisvalid AND indisready
          AND pg_get_indexdef(indexrelid, 1, true) = 'remnawave_node_id'
          AND pg_get_indexdef(indexrelid, 2, true) = 'connection_id'
          AND pg_get_indexdef(indexrelid, 3, true) = 'status'
          AND indnkeyatts = 2 AND indnatts = 3 AND indpred IS NULL
    ) THEN
        RAISE EXCEPTION 'The node lookup index needs inspection before retrying the migration';
    END IF;
END $$;
RESET statement_timeout;
RESET lock_timeout;
