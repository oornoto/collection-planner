-- =============================================================================
-- Enforce per-user RLS on collection_planner.custom_data and .decisions
--
-- Why: the frontend (index.html) filters these tables client-side with
--   .eq('user_id', currentUser.id). That filter is trivially removable by any
--   authenticated user, so row isolation MUST be enforced by RLS in the DB.
--   This migration makes the isolation authoritative regardless of the client.
--
-- Safe to run repeatedly: policies are dropped-if-exists then recreated, and
-- enabling RLS when already enabled is a no-op.
-- =============================================================================

BEGIN;

-- ---------------------------------------------------------------------------
-- custom_data  (columns: user_id, type, payload)
-- ---------------------------------------------------------------------------
ALTER TABLE collection_planner.custom_data ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "Users read own custom_data"   ON collection_planner.custom_data;
DROP POLICY IF EXISTS "Users insert own custom_data" ON collection_planner.custom_data;
DROP POLICY IF EXISTS "Users update own custom_data" ON collection_planner.custom_data;
DROP POLICY IF EXISTS "Users delete own custom_data" ON collection_planner.custom_data;

CREATE POLICY "Users read own custom_data"
    ON collection_planner.custom_data
    FOR SELECT TO authenticated
    USING (auth.uid() = user_id);

CREATE POLICY "Users insert own custom_data"
    ON collection_planner.custom_data
    FOR INSERT TO authenticated
    WITH CHECK (auth.uid() = user_id);

CREATE POLICY "Users update own custom_data"
    ON collection_planner.custom_data
    FOR UPDATE TO authenticated
    USING (auth.uid() = user_id)
    WITH CHECK (auth.uid() = user_id);

CREATE POLICY "Users delete own custom_data"
    ON collection_planner.custom_data
    FOR DELETE TO authenticated
    USING (auth.uid() = user_id);

-- ---------------------------------------------------------------------------
-- decisions  (columns: user_id, set_id, player_name, tier, decision_type)
-- ---------------------------------------------------------------------------
ALTER TABLE collection_planner.decisions ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "Users read own decisions"   ON collection_planner.decisions;
DROP POLICY IF EXISTS "Users insert own decisions" ON collection_planner.decisions;
DROP POLICY IF EXISTS "Users update own decisions" ON collection_planner.decisions;
DROP POLICY IF EXISTS "Users delete own decisions" ON collection_planner.decisions;

CREATE POLICY "Users read own decisions"
    ON collection_planner.decisions
    FOR SELECT TO authenticated
    USING (auth.uid() = user_id);

CREATE POLICY "Users insert own decisions"
    ON collection_planner.decisions
    FOR INSERT TO authenticated
    WITH CHECK (auth.uid() = user_id);

CREATE POLICY "Users update own decisions"
    ON collection_planner.decisions
    FOR UPDATE TO authenticated
    USING (auth.uid() = user_id)
    WITH CHECK (auth.uid() = user_id);

CREATE POLICY "Users delete own decisions"
    ON collection_planner.decisions
    FOR DELETE TO authenticated
    USING (auth.uid() = user_id);

COMMIT;

-- =============================================================================
-- POST-MIGRATION VERIFICATION (run after COMMIT)
-- Expect rowsecurity = true for both tables, and 4 policies each.
-- =============================================================================
-- SELECT tablename, rowsecurity
--   FROM pg_tables
--  WHERE schemaname = 'collection_planner'
--    AND tablename IN ('custom_data', 'decisions');
--
-- SELECT tablename, policyname, cmd
--   FROM pg_policies
--  WHERE schemaname = 'collection_planner'
--    AND tablename IN ('custom_data', 'decisions')
--  ORDER BY tablename, cmd;
