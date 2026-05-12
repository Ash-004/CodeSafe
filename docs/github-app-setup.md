# GitHub App setup

## 1. Register the App

GitHub → Settings → Developer settings → GitHub Apps → New GitHub App.

| Field | Value |
|---|---|
| Webhook URL | `https://<your-host>/gh/webhook` |
| Webhook secret | random 32-byte string (save it) |
| Subscribe to events | `Pull request`, `Check run` |
| Permissions | Contents: Read · Pull requests: Write · Checks: Write · Security events: Write · Metadata: Read |

Generate a private key (`.pem`) — save it.

## 2. Install the App on a repo

App page → Install App → pick repo(s).

## 3. Configure Praetor server

```bash
export PRAETOR_GH_APP_ID=12345
export PRAETOR_GH_PRIVATE_KEY_PEM="$(cat /path/to/key.pem)"
export PRAETOR_GH_WEBHOOK_SECRET="..."
export ANTHROPIC_API_KEY="..."
praetor serve --port 8080
```

## 4. Verify

Open a PR on the installed repo. Within ~60s:
- A `Praetor` check run appears with `queued → in_progress → completed`.
- SARIF is uploaded to the Security tab under category `praetor`.
- If any CRITICAL/HIGH finding → check run = `failure`.
- If any LOWER → check run = `neutral`.
- If none → check run = `success`.

## 5. Custom check-run conclusions

See `praetor/server/gh_check_run.py::conclusion_for`.
