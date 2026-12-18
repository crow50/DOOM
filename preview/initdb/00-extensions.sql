-- The two extensions the migrations expect. On the real stack db/init does
-- this as part of creating the roles.
CREATE EXTENSION IF NOT EXISTS citext;
CREATE EXTENSION IF NOT EXISTS pg_trgm;
