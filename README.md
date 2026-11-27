# 1claw-git-guard

Finds leaked secrets in your repo and its git history, then moves them into [1Claw](https://1claw.co) with one click. Each secret is replaced in your files with a `1claw://` reference, and a pre-commit hook stops new ones getting in.

![Findings](docs/screenshots/findings.png)

## What it does

- **Scans the working tree and git history.** It checks every file git would commit, plus the last 400 commits on every branch, for:
  - Stripe, OpenAI, Anthropic, AWS, GitHub, Slack, Google, SendGrid and 1Claw keys
  - JWTs, private keys, and passwords inside URLs
  - generic `SOMETHING_KEY=value` lines, but only when the value looks random (high entropy). Placeholders like `your_key_here` or `${KEY}` are skipped.
- **One click to fix.** Pick a vault and path (it suggests one, like `shop_api/stripe_key`) and hit **Move to 1Claw**:
  - The value is stored in the vault as the right secret type, with metadata recording where it came from.
  - Every file that contained it is rewritten, for example `STRIPE_KEY=1claw://production/shop_api/stripe_key`.
  - **Move all** does the whole repo at once.
- **Honest about history.** Moving a secret doesn't erase it from old commits, so those findings are flagged "still in git history, so rotate this key".
- **Protects the repo:**
  - **Pre-commit hook.** Install it from the app or with `git-guard install-hook`. Any commit that adds a secret is blocked. An existing hook keeps running after it.
  - **Tracked `.env` files** can be untracked and added to `.gitignore` in one click.
  - **False positives** can be ignored. Their fingerprint (not the value) goes into `.git-guard-ignore`, or you can add `git-guard:ignore` to the line.
- **Runs your app with references resolved.** `git-guard run -- npm start` reads `.env`, fetches every `1claw://` value from 1Claw, and starts your command with the real values in memory only.
- Drop a folder onto the window to scan it. Material You look, light or dark.

| | |
|---|---|
| ![Moved](docs/screenshots/moved.png) | ![Protect](docs/screenshots/protect.png) |
| Moved: the file now has a `1claw://` reference | Pre-commit hook, tracked `.env`, `run` |
| ![History](docs/screenshots/history.png) | ![Drop](docs/screenshots/empty.png) |
| A token that only exists in an old commit | Drop a folder to start |

*(screenshots use a demo repo and a fake local 1Claw server)*

## CLI

The same binary works without the window:

```sh
git-guard scan . --history        # list findings, exit 1 if there are any (good for CI)
git-guard install-hook            # block commits that add secrets
git-guard run -- npm start        # resolve 1claw:// refs from .env, then run
git-guard run --env-file .env.prod -- python app.py
git-guard get 1claw://production/shop_api/stripe_key
```

The hook output looks like this:

```
git-guard: this commit adds secrets, so it was blocked
  OpenAI key  leak.txt:1  sk-p••••••BnM3
```

`run` and `get` use `ONECLAW_API_KEY`, or the key saved with *Remember me* in the app (stored in `~/.config/git-guard/settings.json`, `0600`).

## 1Claw endpoints it uses

| What | Endpoint |
|---|---|
| sign in | `POST /v1/auth/api-key-token` (or `agent-token` for `ocv_` keys) |
| pick a vault | `GET /v1/vaults` |
| store a secret | `PUT /v1/vaults/{id}/secrets/{path}` with `type` + `metadata` |
| resolve `1claw://` refs | `GET /v1/vaults/{id}/secrets/{path}` |

## Building

```sh
cargo build --release
```

Linux needs `libxkbcommon-dev libgl1-mesa-dev libwayland-dev` for the GUI. The CLI also needs `git` on your `PATH`.

## Layout

```
src/
  scanner.rs  detectors, entropy, placeholders, masking (unit tested)
  repo.rs     file walk, history, staged diff, rewrite, untrack, hook (tested on a real temp repo)
  cli.rs      scan / hook / run / get
  app.rs ui.rs  the GUI
  api.rs theme.rs  shared with the other 1claw-* apps
```

MIT licensed.
