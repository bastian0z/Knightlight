# Knightlight on Render

Everything is in one folder, with no subfolders, so you can upload all the files to GitHub in one go.

| File | What it is |
|---|---|
| `index.html` | The whole game |
| `server.js` | The web server: serves the game and runs multiplayer at `/ws` |
| `hub.js` | Multiplayer logic: quick match, lobby, private codes, spectating, reconnects |
| `package.json` | Tells Render to install `ws` and run `npm start` |
| `render.yaml` | Render setup (free plan) |

## Deploy

1. On GitHub, create a repository called `knightlight`.
2. Click **Add file → Upload files**, select **all 6 files**, and click **Commit changes**.
3. On render.com, click **New → Blueprint**, connect the `knightlight` repo, and click **Deploy Blueprint**.
4. Open your `…onrender.com` address and go to **Play → Online**. A green "Server online" line means it worked.

Free Render servers go to sleep after 15 minutes with no visitors. The first visit after that takes up to about a minute to load.

## Update the game

Upload a newer `Knightlight.html` to the repo, renamed to `index.html`. Render redeploys automatically.

## Run it on your own computer

```
npm install
npm start
```

Then open http://localhost:8787.
