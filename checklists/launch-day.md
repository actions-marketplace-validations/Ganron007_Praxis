# Launch Day Security Checklist

Use this checklist to plan release verification. The checks are starting points; their effort and required evidence depend on the application.

> Canonical item titles come from `cli/utils/checklist-data.js` (DES-09) — keep the headings below in sync with it.

---

## The Checklist

### 1. [ ] No exposed .git folder
**Risk:** Attackers can download your entire codebase, including commit history with old secrets.

**How to check:**
```bash
curl -I https://yoursite.com/.git/config
```
Inspect the response body: a 200 response alone may be a generic application page. Confirm that Git metadata is inaccessible.

**Fix:** Configure your web server to deny access to `.git`:
- Nginx: `location ~ /\.git { deny all; }`
- Hosted platforms: verify the deployed behavior rather than assuming a default

---

### 2. [ ] Debug mode disabled
**Risk:** Debug mode exposes stack traces, environment variables, and internal paths.

**How to check:**
- Next.js: Ensure `NODE_ENV=production` in your deployment
- Django: `DEBUG = False` in settings
- Laravel: `APP_DEBUG=false` in .env
- Rails: Check `config/environments/production.rb`

**Fix:** Set production environment variables in your hosting platform.

---

### 3. [ ] Database RLS/Security rules enabled
**Risk:** Without row-level security, any authenticated user can read/write any data.

**How to check:**
- **Supabase:** Dashboard > Authentication > Policies (should have policies on every table)
- **Firebase:** Rules tab (should NOT be `allow read, write: if true`)

**Fix:** Define explicit RLS policies for each table/collection.

---

### 4. [ ] No hardcoded API keys in frontend
**Risk:** Anyone can view your frontend source and steal your keys.

**How to check:**
```bash
# Run the praxis scanner
praxis scan secrets ./src

# Or manually search
grep -r "sk-" ./src
grep -r "api_key" ./src
```

**Fix:** Move secrets to server-side environment variables. Use API routes to proxy requests.

---

### 5. [ ] HTTPS enforced
**Risk:** HTTP traffic can be intercepted and modified (man-in-the-middle attacks).

**How to check:**
1. Visit `http://yoursite.com` (with http, not https)
2. It should redirect to `https://`

**Fix:**
- Most platforms (Vercel, Netlify, Cloudflare) do this automatically
- For custom servers, configure HTTP to HTTPS redirect

---

### 6. [ ] Security headers configured
**Risk:** Missing headers enable clickjacking, XSS, and data sniffing attacks.

**How to check:**
Visit [securityheaders.com](https://securityheaders.com) and enter your URL.

**Fix:** See `/configs/nextjs-security-headers.js` for a drop-in config.

Key headers to set:
- `X-Frame-Options: DENY`
- `X-Content-Type-Options: nosniff`
- `Strict-Transport-Security: max-age=31536000`

---

### 7. [ ] Rate limiting on auth endpoints
**Risk:** Without rate limiting, attackers can brute-force passwords or spam your API.

**How to check:**
Try hitting your login endpoint 100 times quickly. Does it block you?

**Fix:**
- Use middleware like `express-rate-limit` or `@upstash/ratelimit`
- Most auth providers (Clerk, Auth0, Supabase Auth) include this

---

### 8. [ ] No sensitive data in URLs
**Risk:** URLs are logged by servers, browsers, and proxies. Tokens in URLs get leaked.

**How to check:**
Search your codebase for query parameters like:
- `?token=`
- `?api_key=`
- `?password=`

**Fix:** Send sensitive data in request headers or POST body, never in URLs.

---

### 9. [ ] Error messages don't leak info
**Risk:** Detailed errors help attackers understand your system.

**How to check:**
- Trigger an error (invalid login, bad input)
- Does the message reveal database names, file paths, or stack traces?

**Fix:**
- Show generic errors to users: "Something went wrong"
- Log detailed errors server-side only

---

### 10. [ ] Admin routes protected
**Risk:** Exposed admin panels are #1 target for attackers.

**How to check:**
Try accessing:
- `/admin`
- `/api/admin`
- `/dashboard`

**Fix:**
- Add authentication middleware to all admin routes
- Use separate subdomains for admin (e.g., `admin.yoursite.com`)
- IP whitelist if possible

---

### 11. [ ] .env file is in .gitignore
**Risk:** A committed .env leaks every credential in it through git history — removing the file later does not remove it from history.

**How to check:**
```bash
git ls-files | grep -E '^\.env$'   # must print nothing
grep -x '.env' .gitignore          # must match
```

**Fix:** Add `.env` to `.gitignore`. If it was ever committed, purge it from history and rotate every credential it contained.

---

### 12. [ ] .env.example exists with placeholder values
**Risk:** Without a template, developers improvise secret handling and commit real values.

**How to check:**
- `.env.example` exists in the repo root
- Every value is an obvious placeholder (`your-key-here`), never a real credential

**Fix:** Generate one with `praxis fix env-template` and commit placeholders only.

---

### 13. [ ] Service role key is server-side only
**Risk:** A frontend service-role key bypasses row-level security entirely — anyone can extract it from the browser bundle.

**How to check:**
Search frontend source and the built bundle for the service-role key (Supabase `service_role`, or equivalent admin credential); only the anon/public key may ship to the browser.

**Fix:** Proxy privileged operations through your server; ship only anon/public keys to the client.

---

### 14. [ ] JWT tokens expire within 24 hours
**Risk:** Long-lived tokens turn any leak into a durable credential.

**How to check:**
Decode an issued token and confirm `exp - iat` is at most 24 hours, or check the auth provider's session/token lifetime settings.

**Fix:** Set short access-token expiry with refresh rotation.

---

### 15. [ ] Input validation on all API endpoints
**Risk:** Unvalidated input reaches queries, shells, and templates unchecked — the precondition for injection flaws.

**How to check:**
Every endpoint typed-parses and validates its payload (types, ranges, lengths, allowlisted values) at the boundary before use.

**Fix:** Validate and typed-parse every request payload at the boundary (e.g., zod/valibot/Pydantic at the route layer); reject invalid input with a generic error.

---

### 16. [ ] Token limits set on all LLM API calls
**Risk:** Unbounded generation burns budget and amplifies abuse — one prompt can produce maximum-length responses indefinitely.

**How to check:**
Every LLM call site sets `max_tokens` (or equivalent) and the app enforces per-user rate limits.

**Fix:** Set `max_tokens` per call and enforce per-user rate limits.

---

### 17. [ ] Budget caps configured in AI provider dashboard
**Risk:** A runaway loop or compromised key can drain the account uncapped.

**How to check:**
Provider dashboard shows spend caps and alerts configured for the project API key.

**Fix:** Configure provider spend caps and alerts; rotate keys on anomaly.

---

### 18. [ ] praxis scan runs in CI pipeline
**Risk:** Findings never gate merges and accumulate silently after launch.

**How to check:**
CI runs the Praxis action (or `praxis scan ci`) on every pull request and fails on threshold breaches.

**Fix:** Add the Praxis GitHub Action (`Ganron007/Praxis@v2`) or a `praxis scan ci .` step to your pipeline.

---

### 19. [ ] Pre-push hook installed
**Risk:** Secrets reach the remote before any CI gate can see them.

**How to check:**
```bash
praxis guard status   # or inspect .git/hooks/pre-push
```

**Fix:** Install the pre-push guard (`praxis guard`) so secret commits are blocked locally.

---

## Bonus Checks (If You Have Time)

- [ ] **Dependency audit:** Run `npm audit` or `pip audit`
- [ ] **CORS configured:** Not set to `*` in production
- [ ] **Cookies secured:** `HttpOnly`, `Secure`, `SameSite` flags set
- [ ] **File uploads validated:** Check file types, not just extensions
- [ ] **SQL/NoSQL injection tested:** Use harmless probes in an authorized test environment and verify parameterized queries

---

## After Launch

Security is ongoing. Schedule monthly reviews:
1. Re-run this checklist
2. Check for dependency updates
3. Review access logs for suspicious activity
4. Review credential exposure and rotate keys according to provider guidance and incident requirements

---

Record the evidence, unresolved findings, and the owner of each release decision.
