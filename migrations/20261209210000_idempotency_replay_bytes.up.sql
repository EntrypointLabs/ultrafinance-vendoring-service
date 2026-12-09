-- =============================================================================
-- Replayed answers, byte for byte (010)
-- jsonb re-orders the keys of a JSON object, so a replayed response differed
-- from the first one. json keeps the stored text exactly as it was sent.
-- =============================================================================

alter table idempotency_record alter column response_body type json using response_body::json;
alter table idempotency_key alter column response_body type json using response_body::json;
