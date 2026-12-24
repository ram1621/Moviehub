# MOVIEHUB Chat

MOVIEHUB is being rebuilt as a free-to-use chat website: people can create accounts, find other members, start private conversations, create group chats and exchange text messages.

## Current chat foundation

- Responsive chat interface for desktop and mobile
- Account registration and sign-in using bcrypt password hashes and signed JWT sessions
- User search by username or display name
- Private one-to-one conversations
- Group conversations
- Text messaging with message history
- Profile display name and short bio
- Conversation polling for message updates (not WebSocket push)
- PostgreSQL schema isolated with `mh_` table names so it does not overwrite the earlier MOVIEHUB tables

## Local setup

1. Install Node.js 20 or newer and PostgreSQL.
2. Run `npm install`.
3. Apply `chat-schema.sql` to your PostgreSQL database.
4. Set `DATABASE_URL` and a long random `JWT_SECRET` in your environment.
5. Set `CORS_ORIGIN` to the exact site origin if using a separate frontend.
6. Run `npm start`.

Never commit `.env` or paste database credentials into public files or chat messages. Set secrets privately in your hosting provider's environment settings.

## API overview

- `GET /health`, `GET /api/status`
- `POST /api/auth/register`, `POST /api/auth/login`, `GET /api/auth/me`, `POST /api/auth/logout`
- `GET /api/chat/users?q=`
- `GET /api/chat/conversations`, `POST /api/chat/conversations`
- `GET /api/chat/conversations/:id/messages`
- `POST /api/chat/conversations/:id/messages`
- `POST /api/chat/conversations/:id/read`
- `PATCH /api/chat/profile`

Authenticated endpoints require `Authorization: Bearer <token>`.

## Important status

The chat schema has been created and verified on the configured Neon branch. The repository now contains the chat frontend and API code, but the live Render deployment still needs to rebuild and receive its private environment variables. The Render service is not yet confirmed to be connected to Neon or fully tested end to end.

This first chat version supports text messages only. It does not yet include image/file sharing, voice/video calls, end-to-end encryption, push notifications, typing indicators, contact syncing or WebSocket real-time delivery. Do not describe it as a WhatsApp replacement or production-hardened messenger until those features and security tests are completed.
