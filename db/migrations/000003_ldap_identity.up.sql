-- Identity now comes from LDAP. The credentials table held both the address list
-- and the password hashes; both move to the directory. PostgreSQL keeps one mail
-- tenant per directory user, keyed by entryuuid, and the canonical address on the
-- tenant itself.

ALTER TABLE public.accounts ADD COLUMN external_id text;
ALTER TABLE public.accounts ADD COLUMN primary_address text;

-- Preserve existing installations: the primary credential becomes the tenant's
-- canonical address. External IDs stay NULL until the first LDAP lookup fills them.
UPDATE public.accounts a
SET primary_address = c.address
FROM public.credentials c
WHERE c.account_id = a.id
  AND c.primary_identity = TRUE
  AND a.primary_address IS NULL;

-- PostgreSQL unique indexes allow many NULLs, so legacy rows without an external
-- ID coexist until LDAP resolves them.
CREATE UNIQUE INDEX accounts_external_id_key ON public.accounts (external_id);
CREATE UNIQUE INDEX accounts_primary_address_key ON public.accounts (lower(primary_address));

-- has_mailbox_right compared the user's primary credential domain to the shared
-- mailbox owner domain. The primary address now lives on the tenant.
CREATE OR REPLACE FUNCTION public.has_mailbox_right(p_mailbox_id bigint, p_account_id bigint, p_right character) RETURNS boolean
    LANGUAGE plpgsql STABLE
    AS $$
DECLARE
    v_rights TEXT;
    v_is_owner BOOLEAN;
    v_owner_domain TEXT;
    v_user_domain TEXT;
BEGIN
    SELECT
        (account_id = p_account_id),
        owner_domain
    INTO v_is_owner, v_owner_domain
    FROM mailboxes
    WHERE id = p_mailbox_id;

    IF v_is_owner THEN
        RETURN TRUE;
    END IF;

    SELECT rights INTO v_rights
    FROM mailbox_acls
    WHERE mailbox_id = p_mailbox_id AND account_id = p_account_id;

    IF v_rights IS NOT NULL AND position(p_right IN v_rights) > 0 THEN
        RETURN TRUE;
    END IF;

    IF v_owner_domain IS NOT NULL THEN
        SELECT SPLIT_PART(primary_address, '@', 2) INTO v_user_domain
        FROM accounts
        WHERE id = p_account_id AND primary_address IS NOT NULL;

        IF v_user_domain = v_owner_domain THEN
            SELECT rights INTO v_rights
            FROM mailbox_acls
            WHERE mailbox_id = p_mailbox_id AND identifier = 'anyone';

            IF v_rights IS NOT NULL AND position(p_right IN v_rights) > 0 THEN
                RETURN TRUE;
            END IF;
        END IF;
    END IF;

    RETURN FALSE;
END;
$$;

DROP TABLE public.credentials;
