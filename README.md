# MOVIEHUB

MOVIEHUB is a worldwide video and movie-sharing platform. Viewers can discover videos; creators can publish YouTube embeds and upload their own rights-cleared videos. The intended consumer experience is free. Infrastructure may require paid plans as usage grows.

## Current backend foundation

- PostgreSQL schema for users, videos, comments, likes and reports
- Password hashing with bcrypt and signed JWT sessions
- Rate-limited authentication endpoints
- Public video feed and video details
- YouTube video registration (official YouTube embed playback)
- Direct-to-object-storage signed upload URLs (S3-compatible storage such as Cloudflare R2)
- New uploads enter a pending moderation state
- Admin video approval/rejection/removal endpoints
- Security headers, input validation and health/status endpoints

## Local setup

1. Install Node.js 20 or newer and PostgreSQL.
2. Run `npm install`.
3. Create a database and execute `schema.sql` against it.
4. Copy `.env.example` to `.env` and set `DATABASE_URL`, `JWT_SECRET`, `ADMIN_EMAILS`, and the S3-compatible storage settings.
5. Set `CORS_ORIGIN` to the exact frontend origin.
6. Run `npm start`.

Never commit `.env` or put storage credentials in browser JavaScript. Configure environment variables in your hosting provider's secret/environment settings.

## API overview

- `GET /health`, `GET /api/status`
- `POST /api/auth/register`, `POST /api/auth/login`, `GET /api/auth/me`
- `GET /api/videos?q=&category=&limit=`, `GET /api/videos/:id`
- `POST /api/videos/youtube` (authenticated)
- `POST /api/uploads/sign` (authenticated; returns a short-lived direct upload URL)
- `GET /api/videos/:id/comments`, `POST /api/videos/:id/comments` (authenticated)
- `POST /api/videos/:id/like`, `DELETE /api/videos/:id/like` (authenticated)
- `POST /api/videos/:id/report`
- `GET /api/admin/videos/pending`, `PATCH /api/admin/videos/:id` (administrator)

All authenticated endpoints require `Authorization: Bearer <token>`.

## Production configuration still required

The backend code does not create third-party accounts or provision infrastructure. Before enabling public uploads, configure a managed PostgreSQL database and private S3-compatible bucket, set environment secrets, configure CORS and a custom domain, run `schema.sql`, and test uploads, playback, abuse controls, backups and moderation. The upload endpoint issues signed PUT URLs; the client must PUT the file to that URL with its original Content-Type. Videos remain pending until an administrator approves them.

The existing browser interface is still an early frontend and has not yet been wired to all these APIs. Do not advertise the platform as fully production-ready until frontend integration, end-to-end testing, storage lifecycle controls, copyright/report workflows, and operational monitoring are complete.
