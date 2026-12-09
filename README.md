# Knightlight — free multiplayer server

This folder holds the whole game (`public/index.html`) and a small relay server. The server lets players find each other with quick match, see open games in a lobby, join with 6-letter codes or a QR code, watch games and reconnect after a dropped connection.

The server only passes messages between the two players. The chess rules, clocks and engines all run in the browser, so the server is tiny and fits in free plans.

You don't need a server to play. Without one, the game falls back to peer-to-peer codes and still works.

---

## Option 1 — Cloudflare Workers (recommended, free, no card)

Cloudflare's free Workers plan includes Durable Objects with WebSockets, and you sign up with just an email. Your game will live at `https://knightlight.<your-name>.workers.dev`.

The server uses WebSocket hibernation, so an idle game costs nothing. The free plan allows 100,000 requests a day, and 20 WebSocket messages count as one request. That is roughly a few thousand games a day.

### A. No terminal (GitHub + Cloudflare dashboard)

1. Create a free account at **github.com** and at **dash.cloudflare.com**. Cloudflare does not ask for a card on the Free plan.
2. On GitHub, click **New repository** and name it `knightlight`. Then use **uploading an existing file** to drag in *everything inside this folder* (`public`, `src`, `server`, `package.json`, `wrangler.toml` and the rest).
3. In Cloudflare, open **Workers & Pages → Create → Import a repository**. Connect GitHub, pick `knightlight`, and leave the settings as they are:
   - Build command: *(empty)*
   - Deploy command: `npx wrangler deploy`
4. Click **Deploy**. After about a minute you get a `…workers.dev` link. Open it, go to **Play → Online**, and you should see **Server online**.

Every time you push a change to GitHub, Cloudflare redeploys it on its own.

*One-click option:* once the repo is public, you can add this button to it. Replace `YOUR-NAME` with your GitHub name.

```
[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/YOUR-NAME/knightlight)
```

### B. With a terminal (Node 18+)

```bash
npm install
npx wrangler login      # opens the browser once
npx wrangler deploy     # prints your https://knightlight.<name>.workers.dev URL
```

To test locally, run `npx wrangler dev` and open http://localhost:8787.

---

## Option 2 — Render (free Node hosting)

1. Put this folder in a GitHub repo (same as step 2 above).
2. At **render.com**, choose **New → Blueprint**, pick the repo, and click **Apply**. The included `render.yaml` sets everything up.
3. You get a `https://knightlight.onrender.com`-style address.

Note: free Render services go to sleep after 15 minutes with no visitors. The first visit after that takes up to about a minute to wake up. If the server restarts during a game, Knightlight reconnects and resyncs the game on its own. Some accounts may be asked to verify a card. If yours is, use Cloudflare instead.

---

## Option 3 — Your own computer

```bash
npm install
npm start               # http://localhost:8787
```

Friends on the same Wi-Fi can open `http://<your-computer's-IP>:8787`.

---

## Using one server from anywhere

- **The page itself:** opening your server's address connects to it automatically.
- **The standalone `Knightlight.html` file** (or a copy on GitHub Pages or itch.io): go to **Settings → Online server → My server** and paste your server's address. You can also add `?server=wss://knightlight.<name>.workers.dev/ws` to the URL.
- **Invite links:** links look like `…/#join=ABC123`, and `…/#watch=ABC123` opens a game as a spectator.

## What's in here

| Path | What it is |
|---|---|
| `public/index.html` | The complete game (engines included) |
| `src/hub.js` | Relay logic: rooms, quick match, lobby, spectators, rejoin |
| `src/worker.js` | Cloudflare Worker + Durable Object (`Hub`) |
| `server/node.js` | The same hub for any Node host |
| `wrangler.toml` | Cloudflare config |
| `render.yaml` | Render config |

## Updating the game

Replace `public/index.html` with a newer `Knightlight.html` (rename it to `index.html`), then redeploy or push to GitHub.
