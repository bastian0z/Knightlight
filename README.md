# Knightlight on Render + Neon

All files sit in one folder, with no subfolders.

| File | What it is |
|---|---|
| `index.html` | The whole game |
| `server.js` | Web server: the page, online play at `/ws`, accounts, friends, admin, security headers and rate limits |
| `hub.js` | Online play: quick match, lobby, private codes, spectating, reconnects (with seat tokens) |
| `db.js` | Accounts, cloud saves, friends, clubs, punishments, appeals and admin tools (Postgres) |
| `anticheat.js` | Fair-play checks: screens online games and runs Stockfish on the server for flagged ones |
| `package.json` | Tells Render to install `ws` and `pg`, then run `npm start` |
| `render.yaml` | Render setup (free plan), which asks for `DATABASE_URL` |

## Update an existing deploy

1. In your GitHub repo, upload all 8 files and replace the old ones.
2. Commit. Render redeploys on its own.
3. The database updates itself the first time the new server starts. Existing accounts keep working.

## First-time setup

1. **Database:** on neon.com, create a free project. No card is needed. Click **Connect** and copy the connection string.
2. **Code:** upload the 7 files to a GitHub repo.
3. **Server:** on render.com, choose **New → Blueprint**, pick the repo, and paste the Neon string when it asks for `DATABASE_URL`.

In Render's **Logs**, you should see `Accounts: on (database connected)`.

## Admins and moderators

- The account named **bas** becomes an admin automatically when the server starts. To choose different admins, set an `ADMINS` environment variable on Render (comma-separated usernames).
- Admins can make other players **moderators** or admins from the player's profile (Admin → More actions).
- **Moderators** can handle reports, warn, mute (up to 3 days) and suspend (up to 3 days). Everything else is admin-only.
- **Staff need two-factor sign-in** before the Admin/Moderate tab unlocks.

The staff page:

- **Report queue:** "Take next report" picks the most important open report, locks it to you, and shows the evidence: the reported player's history, their games with the reporter, and the private messages between the two of them (only that conversation). Reports from Verified players and staff come first. Actions: dismiss, warn, mute, suspend, ban; then the next report opens.
- **Find a player** opens their profile with an Admin section: Overview (warn, mute, suspend, verify, note), Games (ratings, remove or give back a game's rating points), Account (devices, password, two-factor, recovery code), Profile (name, bio, avatar, badges), Progress (their settings, learning, friends) and History.
- **Undo:** most actions can be undone from Recent actions or the player's History.
- **Badges:** Verified (blue check next to their name everywhere, highlighted profile, reports go first, a small boost in search) and Founder. Players choose up to 5 badges or achievements to show.

## Install as an app

- The server also serves `/manifest.webmanifest`, `/sw.js` and the app icons, so phones and computers can install Knightlight like an app (Profile → Settings → Install the app; on iPhone: Share → Add to Home Screen).
- Once installed or visited, the page also opens without a connection. Bots, analysis, puzzles and lessons work offline.

## Replays

- Every finished online game is saved with its moves. Its replay link looks like `/g/123` and opens for anyone, even when they're not signed in.

## Ratings

- Online games with a clock are rated separately as bullet (1 min), blitz (3–5 min) or rapid (10+ min). Games with no clock are casual.
- Everyone starts at 1200. A rating shows **?** until 5 games are played.
- A result only counts when both players' apps agree on it, or when a player reports their own loss. If only the winner reports (the other app is gone), it counts after 45 seconds.

## Clubs
Players can be in up to 5 clubs, and a club holds up to 100 members. Each club has a chat (the last 300 messages are kept), a leaderboard and an owner who can name officers.
- Clubs are open by default. An invite-only club can be joined only through an invite from a friend who's already a member.
- When the owner leaves, the club passes to the next officer, or to the longest-standing member if there are no officers.
- Admins and moderators can open any club and read its chat. They can remove members and delete the club.
- Muted players can't post in club chat.
- The tables (`kl_clubs`, `kl_club_members`, `kl_club_msgs`) are created automatically on start.

## Insights
Insights are worked out in the player's browser, not on the server. Each finished game against a bot or online opponent gets a quick engine review while the player isn't playing. The summary is saved with the player's progress, so it syncs across devices. The rating chart comes from the player's rated online games, leaving out any game an admin removed points from.

## Opening fast and working offline
After the first visit, the site opens instantly from a copy saved on the device. It checks for a newer version in the background and shows "New version available · Refresh" when there is one. Bots, puzzles, lessons, openings and analysis all work with no internet connection. Online play and accounts need the server.

The page pings `/health` as soon as it opens, so the free Render server starts waking up before anyone taps Online.

## Looks and themes
- **Colour presets:** Black (the default: pure black with a blue accent), Navy, Warm, Forest, Grape and Light. Players can also pick their own background, card, text and accent colours.
- **Saved themes:** a theme stores the colours, board, pieces and sound pack. Up to 12 can be saved and shared with a code or a link (`/?look=KL1.…`). Opening a link offers to apply the theme.
- **Per-mode boards:** puzzles and lessons, and analysis, can each use a different board and piece set from games.
- **Sync:** everything is part of the player's settings, so it follows their account.

## Fair play (anticheat)
Every online game is screened when it ends. The screen uses:
- move times measured by the server
- how often a player left the game tab on their turn and moved right after coming back (reported by their app)
- big rating upsets
- a random 1 in 10 sample

Screened games get a deep check. Stockfish, the same build that ships inside index.html, runs on the server in the background and measures near-best moves, exact engine matches and average loss per move against what's normal for the player's rating. A cheating report also triggers a check of that player's recent games. A case opens when a game looks engine-like, or when several recent games are borderline.

**Nothing is punished automatically.** Cases wait in the staff queue (Admin → Queue → Fair play), and a moderator or admin decides.

Optional environment variables:
- `AC_SAMPLE` sets the share of other games that get a random check. The default is `0.1`; set `0` to turn random checks off.
- `AC_DEPTH` sets the engine depth (8–16, default 11). A higher depth is more accurate but slower.

## Blind reviews and appeals
Staff never see who is involved while they decide a report, a fair-play case or an appeal. Players are shown as "Reported player", "Reporter" or "Player", and their names are replaced inside messages. Names show up again only in the log, after the decision.

Every warning, mute, suspension, ban and rating removal is recorded. Players see them under Me → Account → Punishments & appeals and can appeal any active one. They can appeal again after a denial.

Suspended and banned players get a limited pass when they try to sign in, so they can still appeal and see the decision with the reason. The pass lasts 6 hours. To keep passes valid across server restarts, set `APPEAL_SECRET` to any long random text in Render. Without it, a player just signs in again to get a new pass.

Any staff member can decide an appeal. Accepting it lifts the punishment: the ban or mute ends, the warning is removed, or the rating points are given back.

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
