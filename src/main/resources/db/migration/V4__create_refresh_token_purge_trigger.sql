CREATE OR REPLACE FUNCTION keymaster.refresh_token_purge()
RETURNS trigger
LANGUAGE plpgsql
AS $function$
BEGIN
    DELETE FROM keymaster.refresh_token
    WHERE id IN (
        SELECT id
        FROM keymaster.refresh_token
        WHERE expires_at < now() - interval '1 day'
        ORDER BY expires_at
        LIMIT 100
        FOR UPDATE SKIP LOCKED
    );

    RETURN NULL;
END;
$function$;

CREATE TRIGGER refresh_token_purge_trg
AFTER INSERT ON keymaster.refresh_token
FOR EACH STATEMENT
EXECUTE FUNCTION keymaster.refresh_token_purge();
