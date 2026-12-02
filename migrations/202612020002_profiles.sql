CREATE TABLE account_profiles (
    principal_id uuid PRIMARY KEY REFERENCES principals (id),
    display_name text NOT NULL DEFAULT '',
    bio text NOT NULL DEFAULT '',
    avatar_png bytea CHECK (octet_length(avatar_png) <= 262144)
);
