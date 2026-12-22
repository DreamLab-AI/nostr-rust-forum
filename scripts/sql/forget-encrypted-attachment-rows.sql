-- Writes. The pod worker's database (binding REPLAY_DB).
--
-- For going back to a pod worker from before encrypted attachments, which refunds a deleted one without
-- its row and would refund it again when the sweep reaches the row. The files are kept; the temporary ones
-- no longer expire. When to run it:
-- docs/runbooks/encrypted-attachments-rollout.md, "Going back to an earlier pod worker".
DELETE FROM media_expiry WHERE r2_key LIKE '%.age';
