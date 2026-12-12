# Knightlight on Render + Neon

All files sit in one folder, with no subfolders.

| File | What it is |
|---|---|
| `index.html` | The whole game |
| `server.js` | Web server: the page, online play at `/ws`, accounts, friends, admin, security headers and rate limits |
| `hub.js` | Online play: quick match, lobby, private codes, spectating, reconnects (with seat tokens) |
| `db.js` | Accounts, cloud saves, friends and admin tools (Postgres) |
| `package.json` | Tells Render to install `ws` and `pg`, then run `npm start` |
| `render.yaml` | Render setup (free plan), which asks for `DATABASE_URL` |

## Update an existing deploy

1. In your GitHub repo, upload all 7 files and replace the old ones.
2. Commit. Render redeploys on its own.
3. The database updates itself the first time the new server starts. Existing accounts keep working.

## First-time setup

1. **Database:** on neon.com, create a free project. No card is needed. Click **Connect** and copy the connection string.
2. **Code:** upload the 7 files to a GitHub repo.
3. **Server:** on render.com, choose **New → Blueprint**, pick the repo, and paste the Neon string when it asks for `DATABASE_URL`.

In Render's **Logs**, you should see `Accounts: on (database connected)`.

## Admins

- The account named **bas** becomes an admin automatically when the server starts.
- To choose different admins, add an environment variable called `ADMINS` on Render with comma-separated usernames, for example `bas,alice`.
- Admins can also promote other players from the Admin tab.
- Admin names can't be registered by anyone else, even if the account is deleted.
- **Admins must turn on two-factor sign-in** (Profile → Two-factor sign-in) before the Admin tab unlocks. It works with any authenticator app (Google Authenticator, Microsoft Authenticator, 1Password …). Admins can't turn it off while they are admins.
- If an admin loses their phone, their recovery code still signs them in and turns two-factor off so they can set it up again.

The Admin tab includes:

- **Reports:** an inbox of player reports, with one-tap mute, suspend or dismiss. Reporters are told when their report was reviewed.
- **Live view:** who's online, games in progress and database size.
- **Messages:** announcements shown to everyone online, and a pause on new games for maintenance.
- **Player tools:** search, mute chat for 1 h or 24 h, private admin notes, suspend for 24 h or 7 days, ban, unsuspend, disconnect, sign out everywhere, unlock, rename, clear bio, reset password, make admin, and delete.
- **Live games:** close any game in progress.
- **Audit log:** a record of every admin action.

## Install as an app

- The server also serves `/manifest.webmanifest`, `/sw.js` and the app icons, so phones and computers can install Knightlight like an app (Profile → Settings → Install the app; on iPhone: Share → Add to Home Screen).
- Once installed or visited, the page also opens without a connection. Bots, analysis, puzzles and lessons work offline.

## Replays

- Every finished online game is saved with its moves. Its replay link looks like `/g/123` and opens for anyone, even when they're not signed in.

## Ratings

- Online games with a clock are rated separately as bullet (1 min), blitz (3–5 min) or rapid (10+ min). Games with no clock are casual.
- Everyone starts at 1200. A rating shows **?** until 5 games are played.
- A result only counts when both players' apps agree on it, or when a player reports their own loss. If only the winner reports (the other app is gone), it counts after 45 seconds.

## Security

- **Page:** a strict Content-Security-Policy, where only the game's own scripts (pinned by hash) can run. It also sends `nosniff`, `frame-ancestors 'none'`, HSTS, `no-referrer` and a locked-down Permissions-Policy.
- **Passwords:** hashed with scrypt, and they need 8+ characters that aren't on a common-password list.
- **Wrong passwords:** after too many wrong tries, the server slows down per IP and per account, with a short lock that grows to at most 1 hour.
- **Sessions:** session tokens are stored hashed. Each account can have up to 8 devices, and sessions expire after 60 days unused. A saved session is only ever sent back to the server it came from.
- **Two-factor sign-in:** optional for players, required for admins. Codes are standard 6-digit TOTP; each code works once.
- **Recovery and devices:** one-time recovery codes take the place of email. Players can see their devices and sign out any of them.
- **Games:** each seat in an online game has a secret token, so nobody else can take a disconnected player's place.
- **Chat:** messages between friends, in-game chat, bios and usernames go through a bad-word filter. Blocked players can't message, challenge or add you.
- **Rate limits:** every message type has its own limit. On top of that, each connection gets 25 messages/s (bursts of 80), each IP gets 16 connections, chat is capped at 5 messages per 10 s, and pages are capped at 300 requests per minute.

## Storage

- New tables (messages, notifications, reports, blocks, rated games) are created automatically on start. Each conversation keeps its last 300 messages, and each player's inbox its last 100 items.
- Moves are stored at 1 byte each, and each player's save is one compressed record. Unchanged saves are skipped.
- The page is sent compressed: about 7 MB instead of 10 MB. Repeat visits reuse the browser's copy.
