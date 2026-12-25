-- Upgrade an existing database: users can have a picture as their avatar. NULL keeps the coloured initial.
-- $ sqlite3 threadbare.db < migrations/avatars.sql
ALTER TABLE users ADD COLUMN "avatar" TEXT;
