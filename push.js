// Knightlight push notifications (Web Push). Works when the site is closed, on Android, Windows, Mac and Linux
// browsers, and on iPhone/iPad once Knightlight is added to the home screen (iOS 16.4+).
// The VAPID key pair is created once and kept in the database, so there is nothing to configure.
// Optional: set VAPID_PUBLIC_KEY / VAPID_PRIVATE_KEY / VAPID_SUBJECT in Render to use your own keys.
import webpush from 'web-push';

const TTL = { move: 300, challenge: 3600, friend: 86400, msg: 86400, club: 43200, appeal: 7 * 86400, daily: 3 * 86400 };

function inQuiet(qh) {
  if (!qh || !qh.on) return false;
  const now = new Date(), mins = ((now.getUTCHours() * 60 + now.getUTCMinutes() + (qh.tz | 0)) % 1440 + 1440) % 1440;
  const p = (s) => { const [h, m] = String(s).split(':').map(Number); return h * 60 + m; };
  const a = p(qh.from), b = p(qh.to);
  return a <= b ? mins >= a && mins < b : mins >= a || mins < b;
}

export function createPush({ accounts, isVisible }) {
  let pub = null, ready = null;
  function init() {
    if (ready) return ready;
    ready = (async () => {
      let p = process.env.VAPID_PUBLIC_KEY, k = process.env.VAPID_PRIVATE_KEY;
      if (!p || !k) {
        const saved = await accounts.meta('vapid');
        if (saved) ({ p, k } = JSON.parse(saved));
        else { const g = webpush.generateVAPIDKeys(); p = g.publicKey; k = g.privateKey; await accounts.meta('vapid', JSON.stringify({ p, k })); }
      }
      webpush.setVapidDetails(process.env.VAPID_SUBJECT || 'mailto:admin@knightlight.app', p, k);
      pub = p; return p;
    })();
    ready.catch(() => { ready = null; });
    return ready;
  }
  return {
    publicKey: init,
    // kind: challenge | friend | msg | move | club | appeal | daily
    // payload: { title, body, tag, url }
    async send(uid, kind, payload, opts) {
      try {
        if (!uid || (!(opts && opts.always) && isVisible(uid))) return 0; // they're looking at the app: the in-app alert is enough
        await init();
        const subs = await accounts.pushTargets(uid); if (!subs.length) return 0;
        const prefs = subs[0].push_prefs || {};
        if (prefs[kind] === false || inQuiet(prefs.quiet)) return 0;
        const data = JSON.stringify({ title: String(payload.title || 'Knightlight').slice(0, 80), body: String(payload.body || '').slice(0, 180), tag: payload.tag || kind, url: payload.url || '/', kind });
        let sent = 0;
        await Promise.all(subs.map((s) => webpush.sendNotification({ endpoint: s.endpoint, keys: { p256dh: s.p256dh, auth: s.auth } }, data, { TTL: TTL[kind] || 3600, urgency: kind === 'move' || kind === 'challenge' ? 'high' : 'normal' })
          .then(() => { sent++; })
          .catch((e) => { if (e && (e.statusCode === 404 || e.statusCode === 410)) accounts.pushUnsub(s.endpoint).catch(() => { }); })));
        return sent;
      } catch (e) { console.error('push', e.message); return 0; }
    }
  };
}
