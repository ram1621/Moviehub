-- MOVIEHUB Chat schema
-- The live Neon branch already has these tables. This file documents the chat schema.
-- Safe to run repeatedly; it does not drop or overwrite existing tables.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS mh_users (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  username VARCHAR(24) NOT NULL UNIQUE,
  email VARCHAR(254) NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  display_name VARCHAR(60) NOT NULL,
  avatar_url TEXT,
  about VARCHAR(160) NOT NULL DEFAULT '',
  is_online BOOLEAN NOT NULL DEFAULT FALSE,
  last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS mh_conversations (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  kind VARCHAR(10) NOT NULL CHECK (kind IN ('direct','group')),
  title VARCHAR(80),
  created_by UUID NOT NULL REFERENCES mh_users(id) ON DELETE CASCADE,
  dm_pair_key TEXT UNIQUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK ((kind='direct' AND dm_pair_key IS NOT NULL AND title IS NULL) OR (kind='group' AND dm_pair_key IS NULL))
);

CREATE TABLE IF NOT EXISTS mh_conversation_members (
  conversation_id UUID NOT NULL REFERENCES mh_conversations(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES mh_users(id) ON DELETE CASCADE,
  role VARCHAR(10) NOT NULL DEFAULT 'member' CHECK (role IN ('owner','member')),
  joined_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_read_at TIMESTAMPTZ,
  PRIMARY KEY(conversation_id,user_id)
);

CREATE TABLE IF NOT EXISTS mh_messages (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  conversation_id UUID NOT NULL REFERENCES mh_conversations(id) ON DELETE CASCADE,
  sender_id UUID NOT NULL REFERENCES mh_users(id) ON DELETE CASCADE,
  body VARCHAR(4000) NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  edited_at TIMESTAMPTZ,
  deleted_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS mh_message_reads (
  message_id UUID NOT NULL REFERENCES mh_messages(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES mh_users(id) ON DELETE CASCADE,
  read_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY(message_id,user_id)
);

CREATE INDEX IF NOT EXISTS mh_members_user_idx ON mh_conversation_members(user_id,conversation_id);
CREATE INDEX IF NOT EXISTS mh_messages_conversation_idx ON mh_messages(conversation_id,created_at DESC);
CREATE INDEX IF NOT EXISTS mh_users_search_idx ON mh_users(lower(username),lower(display_name));
