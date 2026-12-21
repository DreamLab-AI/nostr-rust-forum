-- Read-only. Relay database.
--
-- Decisions the relay took although they were signed after the proposal on their case expired
-- (ADR-2013). New ones are refused at ingest; these stay, and the relay still serves and restores them.
-- An `in_force` row whose outcome is not `reject` should not be applied: an admin can take it back with a
-- supersession that rejects, which is admitted after expiry.
SELECT
  d.decision_id,
  d.case_id,
  d.outcome,
  d.decided_at,
  c.stale_after,
  d.decided_at - c.stale_after AS seconds_late,
  d.superseded_by IS NULL      AS in_force,
  c.state
FROM broker_decisions d
JOIN broker_cases c ON c.id = d.case_id
WHERE c.stale_after IS NOT NULL AND d.decided_at > c.stale_after
ORDER BY d.decided_at;
