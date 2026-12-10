# Knightlight on Render + Neon

All files sit in one folder, with no subfolders.

| File | What it is |
|---|---|
| `index.html` | The whole game |
| `server.js` | Web server: serves the game, handles online play at `/ws`, and runs accounts |
| `hub.js` | Online play: quick match, lobby, private codes, spectating, reconnects |
| `db.js` | Accounts and cloud saves (Postgres) |
| `package.json` | Tells Render to install `ws` and `pg`, then run `npm start` |
| `render.yaml` | Render setup (free plan), which asks for `DATABASE_URL` |

## 1. Get a free database from Neon (no card needed)

1. Go to **neon.com**, click **Sign up**, and sign in with GitHub, Google or email.
2. Create a project and name it `knightlight`. Pick the region closest to your Render server. Your Render service page shows its region: for Oregon, pick US West (Oregon); for Frankfurt, pick Europe (Frankfurt).
3. On the project dashboard, click **Connect**, then copy the connection string. It looks like:
   `postgresql://neondb_owner:xxxx@ep-xxxx.eu-central-1.aws.neon.tech/neondb?sslmode=require`

The server creates its tables on its own. You don't need to run any SQL.

## 2. Put the files on GitHub

In your `knightlight` repo, choose **Add file → Upload files**, select all 7 files, and commit.

## 3. Connect the database on Render

- **New service:** choose **New → Blueprint** and pick the repo. Render asks for `DATABASE_URL`. Paste the Neon string.
- **Existing service:** open it on Render, go to **Environment → Add environment variable**, set **Key** to `DATABASE_URL` and **Value** to the Neon string, then save. Render restarts the service.

In Render's **Logs**, you should see `Accounts: on (database connected)`.

If `DATABASE_URL` is missing, the server still runs, but accounts stay off and online play works without them.

## How storage stays small

- Each move is stored as a single byte: its position in the list of legal moves.
- Each player's save is a single compressed record, so a typical player uses a few KB.
- Password hashes and session tokens are stored as raw bytes.
- Saves are skipped when nothing has changed.
- Each player can be signed in on at most 5 devices, and sessions unused for 90 days are deleted.

## Update the game

Upload a newer `Knightlight.html`, renamed to `index.html`. Render redeploys automatically.
