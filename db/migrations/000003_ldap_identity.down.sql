CREATE TABLE public.credentials (
    id bigint NOT NULL,
    account_id bigint,
    address text NOT NULL,
    password text NOT NULL,
    primary_identity boolean DEFAULT false,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    domain text NOT NULL
);

CREATE SEQUENCE public.credentials_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.credentials_id_seq OWNED BY public.credentials.id;

ALTER TABLE ONLY public.credentials ALTER COLUMN id SET DEFAULT nextval('public.credentials_id_seq'::regclass);

ALTER TABLE ONLY public.credentials ADD CONSTRAINT credentials_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.credentials
    ADD CONSTRAINT credentials_account_id_fkey FOREIGN KEY (account_id) REFERENCES public.accounts(id);

CREATE UNIQUE INDEX idx_credentials_lower_address ON public.credentials (lower(address));
CREATE INDEX idx_credentials_account_id ON public.credentials (account_id);
CREATE UNIQUE INDEX idx_credentials_account_id_one_primary
    ON public.credentials (account_id) WHERE (primary_identity IS TRUE);
CREATE INDEX idx_credentials_account_primary
    ON public.credentials (account_id, primary_identity) WHERE (primary_identity = true);
CREATE INDEX idx_credentials_domain ON public.credentials (domain);

INSERT INTO public.credentials (account_id, address, password, primary_identity, domain)
SELECT id, primary_address, '', TRUE, split_part(primary_address, '@', 2)
FROM public.accounts
WHERE primary_address IS NOT NULL;

DROP INDEX IF EXISTS public.accounts_external_id_key;
DROP INDEX IF EXISTS public.accounts_primary_address_key;
ALTER TABLE public.accounts DROP COLUMN primary_address;
ALTER TABLE public.accounts DROP COLUMN external_id;
