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

## Install on a phone

1. Open the site in Chrome (Android) or Safari (iPhone), then choose **Add to Home screen**.
2. Open the app from the home screen and sign in with the security code.
3. Tap **Turn on alerts for this phone**.

## Setup / re-run (on SAE)

`supabase/setup.mjs` applies `supabase/schema.sql`, creates the owner sign-ins and the SAE device account, and writes `C:\PersonWatch\cloud.json` (device sign-in + VAPID keys). Re-running keeps existing owner codes and VAPID keys; `RESET_CODES=1` issues new codes.

## Release

Bump `APP_VERSION` in `app.js` **and** `version.json` (CI checks they match), push to `main`, and the **Check & deploy** Action publishes to GitHub Pages.
