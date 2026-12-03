-- ============================================================================
-- 003: Application 30-Day Deletion Grace Period
-- ============================================================================
-- Adds `deletion_scheduled_for` to `applications` so soft-deleted applications
-- follow the same 30-day recovery window as developer accounts.
-- While an application is within the 30-day grace window, its row (and slug)
-- remains reserved by UNIQUE (developer_id, slug). Once the grace period
-- expires, the application row is permanently deleted and its slug becomes
-- reusable.

ALTER TABLE applications
    ADD COLUMN IF NOT EXISTS deletion_scheduled_for TIMESTAMPTZ;

-- Backfill any previously soft-deleted applications so the consistency check passes
UPDATE applications
SET deletion_scheduled_for = deleted_at + INTERVAL '30 days'
WHERE deleted_at IS NOT NULL
  AND deletion_scheduled_for IS NULL;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'chk_applications_deleted_consistency'
          AND conrelid = 'applications'::regclass
    ) THEN
        ALTER TABLE applications
            ADD CONSTRAINT chk_applications_deleted_consistency CHECK (
                (deleted_at IS NULL AND deletion_scheduled_for IS NULL)
                OR (deleted_at IS NOT NULL AND deletion_scheduled_for IS NOT NULL)
            );
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_applications_deletion_due
    ON applications (deletion_scheduled_for)
    WHERE deleted_at IS NOT NULL
      AND deletion_scheduled_for IS NOT NULL;
