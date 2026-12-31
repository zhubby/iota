-- Audit rows are immutable. Three tables permit a single transition from
-- a pending NULL to a timestamp, without changing any other column.
CREATE OR REPLACE FUNCTION iota_protect_evidence() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND TG_NARGS = 1 THEN
        IF to_jsonb(OLD) -> TG_ARGV[0] = 'null'::jsonb
           AND to_jsonb(NEW) -> TG_ARGV[0] <> 'null'::jsonb
           AND to_jsonb(OLD) - TG_ARGV[0] = to_jsonb(NEW) - TG_ARGV[0] THEN
            RETURN NEW;
        END IF;
    END IF;
    RAISE EXCEPTION 'immutable evidence in %', TG_TABLE_NAME;
END $$;

DO $$
DECLARE
    target text;
BEGIN
    FOREACH target IN ARRAY ARRAY[
        'account_revisions', 'site_health_alert_audit', 'operation_audit',
        'operation_results', 'notification_dead_letters', 'notification_retries',
        'security_policy_audit', 'security_incident_audit', 'security_incident_assignments',
        'security_duty_schedules', 'security_handovers'
    ] LOOP
        EXECUTE format('CREATE OR REPLACE TRIGGER iota_protect_evidence
            BEFORE UPDATE OR DELETE ON %I FOR EACH ROW
            EXECUTE FUNCTION iota_protect_evidence()', target);
    END LOOP;
END $$;

CREATE OR REPLACE TRIGGER iota_protect_evidence
    BEFORE UPDATE OR DELETE ON account_token_deadlines FOR EACH ROW
    EXECUTE FUNCTION iota_protect_evidence('expires_at_ms');
CREATE OR REPLACE TRIGGER iota_protect_evidence
    BEFORE UPDATE OR DELETE ON security_escalation_events FOR EACH ROW
    EXECUTE FUNCTION iota_protect_evidence('delivered_at_ms');
CREATE OR REPLACE TRIGGER iota_protect_evidence
    BEFORE UPDATE OR DELETE ON security_personal_notifications FOR EACH ROW
    EXECUTE FUNCTION iota_protect_evidence('read_at_ms');
