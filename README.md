# MCode – Backend

Spring Boot 3.5 (Java 17) API for external users, deployed as `mcode.war` on WildFly 33 (like NCRE).
Login is by NIC number (from `REP_ROLE_NEW`, rows with `MCOMPANY = 'EXT'`) + SMS one-time code.
Everything uses the existing WildFly datasource **`java:/HQOracle`** (PRODMIS schema, as MIS).

```
Browser ──HTTPS──> nginx (DMZ) ──> WildFly /mcode/api ──> java:/HQOracle (PRODMIS)
   React app                          │                        REP_ROLE_NEW (read only, shared with MIS)
                                      │                        REPORT_OTP (codes)
                                      │                        INMATM, INWRHMTM, INWHMTDM, GLDEPTM, GLCOMPM (read only)
                                      ├─ sessions + login rate limits: in server memory
                                      └─ audit trail: standalone/log/mcode-audit.log
```

## 1. Database (PRODMIS, once per environment)

**Users: `REP_ROLE_NEW`** (read only, never written by this app; the same table MIS uses for staff).
- A user logs in with their **NIC number, kept in `EPF_NO`** (`901234567V`; 12-digit NICs such as `199012345678` need
  `REP_ROLE_NEW.EPF_NO` and `REPORT_OTP.EPFNO` widened from `VARCHAR2(10)` to 12). They can log in when
  `MCOMPANY = 'EXT'` (case and spaces ignored); the code is sent by SMS to their `MOBILE_NO` (`94XXXXXXXXX` or `07XXXXXXXX`).
  The login reply never shows the mobile number, and is the same for registered and unknown NICs.
  Rows with any other `MCOMPANY` (internal staff) are never accepted.
- The user is identified by `EPF_NO` (their NIC); several rows with the same `EPF_NO` (different `USERTYPE`) are one user.
  `ROLENAME` is shown as the user's name.
- A NIC stored twice with different case (`...V` / `...v`), a missing/invalid mobile number, or different mobile numbers on one user's rows: no SMS is sent (`02_checks.sql` lists these).
- To stop a user: delete the row(s) or change `MCOMPANY` (e.g. `EXTOFF`; it is `CHAR(6)`). Changing `MOBILE_NO` also ends their session.
  This takes effect on their next request.
- External users' `EPF_NO` is their NIC, so it should not clash with staff numbers; `02_checks.sql` (4) checks this, as MIS matches EPF numbers
  ignoring leading zeros. MIS also matches by `ROLEID`. Give them no `ROLEID` that has MIS reports.

**Codes: `REPORT_OTP`**, one row per code sent: `ID` random, `OTP_CODE` = HMAC-SHA256 (never the code),
`NO_OF_ATTEND` attempts, `IS_USED` 0 waiting / 1 used / 2 locked / 3 replaced, `TELNO`, `EPFNO`, `REQUEST_IP`.
Rows older than 30 days are deleted nightly.

| Script | What it does |
|---|---|
| `database/01_report_otp_changes.sql` | **Run once**: widens `OTP_CODE` to 64 and `REQUEST_IP` to `VARCHAR2(45)` (the hash and an IP do not fit the original columns) |
| `database/02_checks.sql` | Read only: column sizes; external users with bad / shared mobiles; EPF numbers clashing with staff; external users with MIS report roles |
| `database/03_admin_queries.sql` | External users, codes sent, locked codes |
| `database/report_otp.sql` | The table as the app expects it. Reference and tests only – the table already exists in PRODMIS |

The app only ever runs `SELECT` on `REP_ROLE_NEW` and the material tables, and writes only `REPORT_OTP`
(all SQL uses bind parameters). The report queries can later move to a read-only account via `MCODE_REPORT_DS`.

**No database tables** for sessions, rate limits or the audit trail:
- Sessions are in server memory: 15 min idle, 8 h maximum, one per user. A restart or redeploy logs everyone out.
- Login rate limits are in memory too, so they reset on restart.
- With **one** WildFly server this is fine. With several behind a load balancer, use sticky sessions; each server then applies the limits on its own.

## 2. WildFly

1. No datasource to create – `java:/HQOracle` is used.
2. Set these **environment variables** for the WildFly process (service account / `standalone.conf(.bat)`), not in `standalone.xml`:

| Variable | Value |
|---|---|
| `MCODE_OTP_PEPPER` | Random secret, 32+ chars. Generate: `openssl rand -base64 48`. Same value on every server |
| `MCODE_SMS_USER` / `MCODE_SMS_DIGEST` | Dialog SMS gateway credentials (ask for new ones for this app – the CBRS ones are in CBRS source code) |
| `MCODE_TRUSTED_PROXIES` | IP of the nginx server(s), comma separated |

3. Audit log file: `bin\jboss-cli.bat --connect --file=wildfly\mcode-logging.cli` (once). Audit lines then go to
   `standalone/log/mcode-audit.log`, rotated daily. WildFly does not delete old files: set up archiving for your retention period.
4. Build and deploy: `mvn clean package`, then copy `target/mcode.war` to `standalone/deployments/`.

The app **refuses to start** if the OTP secret is missing/short, SMS credentials are missing, or developer-only settings are on without the `dev` profile.
On a developer machine, `wildfly/mcode-datasources.cli` sets `mcode.profiles=dev` instead (OTPs in the log, no SMS).

## 3. Running and testing

### a) Automated tests – no database, no WildFly
```
mvn test
```
75 tests: the full login flow, CSRF, wrong/expired/reused codes, lock-out after 5 wrong codes, resend and per-IP limits,
spoofed X-Forwarded-For, 15-minute idle and 8-hour timeouts, staff rows refused, removed users / changed MCOMPANY or mobile,
one session per user, audit lines without codes or tokens, SQL-injection input, error messages not leaking database details,
security headers, unsafe production settings. Uses H2 in Oracle mode with `database/report_otp.sql` and a copy of `REP_ROLE_NEW`.

### b) Local demo – click through the whole app without Oracle or WildFly
```
cd Backend   && mvn spring-boot:test-run        # API on http://localhost:8090/mcode
cd Frontend  && npm run dev:demo                # app on http://localhost:5173
```
Log in with mobile **077 123 4567**. The code is printed in the backend console: `[DEV ONLY - SMS NOT SENT] ... code is 123456`.
Try material **D0210001** (or search "conductor"). `0711111111` is an internal staff row (gets no code).
Demo data: `src/test/resources/demo-data.sql`. The demo is test code and is never packaged in the WAR.

### c) Local WildFly with java:/HQOracle
1. As PRODMIS: run `database/01_report_otp_changes.sql`, then `database/02_checks.sql`. Add a test row to `REP_ROLE_NEW`
   with `MCOMPANY = 'EXT'` and your mobile number.
2. With WildFly running: `bin\jboss-cli.bat --connect --file=<path>\Backend\wildfly\mcode-datasources.cli`
   (sets `mcode.profiles=dev`; do **not** use `spring.profiles.active`, it would also switch NCRE).
3. Deploy `target/mcode.war`. The log shows `Started MCodeApplication`; http://localhost:8080/mcode/api/health returns `{"status":"ok"}`.
4. `npm run dev` in Frontend, open http://localhost:5173, log in with that mobile number.
   The code is printed in the WildFly console (`[DEV ONLY - SMS NOT SENT]`).

### Things to test by hand before go-live
- A real SMS arrives through the Dialog gateway (staging, `dev` profile off).
- Change a user's `MCOMPANY` from `EXT` → they are logged out on their next click.
- Log in as an internal staff mobile number → no SMS.
- Wrong code 5 times → the code stops working; 6th request within 60 s → "A code was sent recently".
- Print / save as PDF and CSV download on the report.

## 4. API

| Method | Path | Login | Notes |
|---|---|---|---|
| GET | `/mcode/api/auth/csrf` | – | Issues `XSRF-TOKEN` cookie |
| POST | `/mcode/api/auth/otp/request` | – | `{nic}` → `{challengeId (REPORT_OTP.ID as a string), expiresInSeconds, resendAfterSeconds, message}` |
| POST | `/mcode/api/auth/otp/verify` | – | `{challengeId, code}` → sets `MCODE_SESSION` cookie |
| GET | `/mcode/api/auth/me` | yes | `{userId, name, maskedMobile, sessionExpiresAt}` |
| POST | `/mcode/api/auth/logout` | yes | Ends the session |
| GET | `/mcode/api/reports/materials?q=&page=0&size=25` | yes | Materials sorted by code, one page at a time (max 50 per page) → `{items, page, size, total}`. Without `q`: all; with `q`: code starts with / name contains |
| GET | `/mcode/api/reports/material-details/{matCd}` | yes | Full material details report |
| GET | `/mcode/api/health` | – | `{"status":"ok"}` |

Every POST needs header `X-XSRF-TOKEN` = value of the `XSRF-TOKEN` cookie. Errors are always `{"error": "..."}`.

## 5. Security controls (and what was fixed compared with CBRS / MIS)

| Area | MCode | Before |
|---|---|---|
| OTP generation | `SecureRandom` | CBRS: `java.util.Random` (predictable) |
| OTP storage | HMAC-SHA256 with a secret outside the DB, bound to the challenge | CBRS: plain text |
| Wrong guesses | 5 per code, then locked; 30 failures per IP per hour | CBRS: unlimited |
| Resending | 60 s cool-down, 5 per number per hour, 20 requests per IP per hour | CBRS: unlimited (SMS flooding / cost) |
| Which number is verified | Server-side challenge id | CBRS: EPF number taken from the posted form |
| Registered-number probing | Same reply, timing and limits for unknown numbers | – |
| Session | Random 256-bit token, HttpOnly + Secure + SameSite=Strict cookie, only its hash kept (in memory), 15 min idle / 8 h max, one session per user, ends when the REP_ROLE_NEW row stops matching | MIS: user data in localStorage, no server session |
| CSRF | Token on every POST incl. login | – |
| SMS gateway | TLS verified, credentials from env, JSON via Jackson | CBRS: trust-all TLS, credentials in source |
| Errors | Generic message to the browser, detail in server log | MIS: database error text returned |
| SQL | Bind parameters only; input validated; LIKE wildcards escaped | – |
| Reports | Login required, 60 calls/user/min, every view in the audit log, unit price hidden by default | MIS: no login |
| Headers | CSP, HSTS, X-Frame-Options DENY, nosniff, no-referrer, no-store on reports | – |

## 6. Open decisions

- Unit price is **hidden** (`mcode.reports.show-unit-price=false`). Turn on only if the business approves showing prices externally.
- Who approves external users and keeps `REP_ROLE_NEW.MOBILE_NO` correct and unique (`02_checks.sql` finds problems).
  The MVMMS account can insert/update/delete `REP_ROLE_NEW`: anyone who can change `MOBILE_NO` can log in as that user.
- How long to keep `mcode-audit.log` files, and who may read them.
- Domain name, TLS certificate, DMZ firewall rule nginx → WildFly:8080 only.
- Penetration test before go-live.
