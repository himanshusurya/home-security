# Home Security

Phone app for the PersonWatch home-security setup:
- Person alerts arrive as notifications with the picture.
- Stop or mute the siren and turn camera audio on or off from the phone.
- See recent alerts with pictures and whether each camera is online.

Live view stays in the CP PLUS ezyKam+ app (there is a button for it).

## How it works

```
SAE (PersonWatch) ──outbound only──▶ Supabase ◀── phones (this app, GitHub Pages)
  detection + fences                  sec_alert / sec-snaps (pictures, 7 days)
  uploads alerts + pictures           sec_state (SAE status, every 30 s)
  sends Web Push to phones            sec_cmd   (phone → SAE commands, Realtime)
  runs commands from sec_cmd          sec_push  (phone push subscriptions)
```

- No VPN and no open ports: SAE only makes outbound HTTPS/WebSocket connections.
- Supabase is the Family Gym project (the free tier allows 2 projects). Security accounts (`app_metadata.sec`) and gym accounts (`app_metadata.profile`) cannot see each other's data (row-level security).
- Pictures are private: the phones get short-lived signed links. SAE deletes alerts and pictures older than 7 days.

## Modes (Home / Away / Sleep)

The Mode card on the home screen sets one shared row, `sec_mode`, that both detectors follow live (Realtime, plus a poll every few seconds). Each detector keeps a copy in `mode.json`, so it keeps the last mode if the internet is down.

- **Home**: no camera is armed. People are only written to the detector's local log; there's no alert, push or siren. Switching to Home also clears open alerts.
- **Away**: every camera is armed (the old behaviour, and the default).
- **Sleep**: only the Sleep cameras are armed, and only between the Sleep times (IST, may cross midnight). By default these are the outdoor cameras. Settings → Sleep mode sets the times, the cameras, whether SAE's siren sounds, and the arming delay.

Away and Sleep arm after the arming delay (default 60 s), so you can leave. Every change is logged in `sec_mode_log` (Settings → Mode history) and announced to the phones once. Only owners can change the mode.

## Install on a phone

1. Open the site in Chrome (Android) or Safari (iPhone).
2. Install it:
   - Android: tap the **Install** bar at the top, or use Chrome's menu → **Install app**.
   - iPhone: Share → **Add to Home Screen**.
3. Open the app from the home screen and sign in with the security code.
4. Tap **Turn on alerts for this phone**.

It is an installed web app rather than an APK on purpose, because a WebView APK can't receive Web Push alerts.

**Sharing:** the 📤 button at the top opens the phone's share sheet (WhatsApp etc.) with the link and install steps. Where sharing isn't available, it copies the link instead. The message never includes a code.

**Profiles:** `himanshu`, `mummy` and `papa` (owners). Codes are in Himanshu's `Secrets\home-security` folder; change one with the Supabase admin API (PUT `/auth/v1/admin/users/{id}`).

**Alerts with the app closed:** Settings → Phone siren → **Send in 20 s**, then close the app. If nothing arrives, follow the "No alert when the app is closed?" checklist in Settings (Chrome battery Unrestricted, Autostart, notifications allowed).

## Updates

- The app checks `version.json` when it opens, when it comes back to the foreground, and every 30 minutes.
- **Update automatically** (Settings → App updates) is on by default. When a newer version is live, the app reloads once onto it.
- With automatic updates off, an **Update now** bar appears instead. Settings → **Check now** checks on demand.
- The app never reloads while a command is running or while a picture is open.

## Setup / re-run (on SAE)

`supabase/setup.mjs` applies `supabase/schema.sql`, creates the owner sign-ins and the SAE device account, and writes `C:\PersonWatch\cloud.json` (device sign-in + VAPID keys). Re-running keeps existing owner codes and VAPID keys; `RESET_CODES=1` issues new codes.

## Release

Bump `APP_VERSION` in `app.js` **and** `version.json` (CI checks they match), push to `main`, and the **Check & deploy** Action publishes to GitHub Pages.
