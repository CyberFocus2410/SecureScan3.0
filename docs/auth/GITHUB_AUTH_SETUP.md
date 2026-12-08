# GitHub Authentication Setup (Identity-Only OAuth)

GitHub sign-in uses OAuth 2.0 Authorization Code + PKCE (`S256`) strictly for user authentication (`read:user user:email`). SecureScan uses GitHub's stable numeric `id` (`subject`) under issuer `https://github.com` and immediately discards the OAuth access token after fetching user identity and verified primary email.

> GitHub login grants **identity only** — it does not request `repo` scopes or authorize repository scanning/GitHub App actions.

## 1. Create a GitHub OAuth App

1. Go to GitHub **Settings** -> **Developer settings** -> **OAuth Apps** -> **New OAuth App**.
2. Set **Authorization callback URL** to:
   - Local development: `http://localhost:8000/api/v1/auth/github/callback`
   - Production: `https://<your-api-domain>/api/v1/auth/github/callback`

## 2. Configure Environment Variables

```env
GITHUB_AUTH_ENABLED=true
GITHUB_CLIENT_ID=<your-github-client-id>
GITHUB_CLIENT_SECRET=<your-github-client-secret>
GITHUB_AUTO_PROVISION_USERS=true
```

## 3. Verification Status

- Automated backend integration tests verify GitHub OAuth identity lookup, verified primary email selection, null-email fallback, immediate discarding of the access token (never stored in DB/sessions/API responses), and refusal to auto-merge with an existing user sharing the same email.
- Live GitHub sign-in requires external `GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET` credentials (`CONFIGURATION_REQUIRED`).
