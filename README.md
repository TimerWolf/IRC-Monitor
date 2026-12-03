# IRCMonitor

A PHP 8.2+ monitor for IRC networks. It supports TLS and SASL SCRAM-SHA-256,
tracks channels and users, and stores events in SQLite.
A web dashboard displays the results.

## Features

- Optional TLS 1.2/1.3 with peer and hostname verification; TLS is on by default.
- IRCv3 CAP negotiation for `sasl`, `message-tags`, `account-notify`, `extended-join`, and `away-notify`.
- SASL SCRAM-SHA-256. Authentication failure is never downgraded silently.
- Heartbeat (PING/PONG) fallback, only when SASL is off and `allow_heartbeat_fallback` is true.
- Channel and user state, with JOIN, PART, QUIT, NICK, KICK, MODE, ACCOUNT, and AWAY events.
- Reconnect with exponential backoff and jitter.
- Dashboard with `password_verify` login, CSRF tokens, strict CSP, and idle timeout.
- Dark and light dashboard themes, saved in the current browser; dark is the default.
- Status updates older than 30 seconds are shown as stale, rather than connected.
- Statistics tab with totals, the last 24 hours and 7 days, events per day for 14 days, and counts by network and type. Counts cover retained events only.
- Settings export as JSON (`?export=settings`, login required). CA file paths are never exported.
- **Full SQLite backup** downloads a consistent snapshot of all database tables.
  Login is required. Unlike settings export, this backup contains stored IRC
  passwords and private status links; SQLite is not encrypted by IRCMonitor, so
  store and transfer the file securely.
- Settings import from a JSON export or an IRCMonitor SQLite database, under "Import settings". Networks with the same name are replaced. Each network keeps its existing CA file path, and uploads cannot set one.
- Each check is judged step by step: connected to the server, logged in, in each configured channel, and the watched user is in each channel. `watch_nick` (default: the monitor nick) and `watch_case_sensitive` (default false) control the user check. A network is Up only when every step passes.
- The dashboard has a Checks column and a log per network showing the latest check and the result of every step (the last 25 runs are kept in the status API).
- Per-network `tls_verify` (accept invalid certificates), `+port` to force TLS, stored SASL and server (PASS) passwords, and renaming of networks are set in the network form. Passwords are never exported or imported.
- Networks saved in the dashboard can be deleted with the trash button (confirmation required; stop the worker first). Networks defined only in the config file cannot be deleted.
- `GET ?api=status` returns the live state, steps and history as JSON (login required).
- Public status links use a random identifier rather than network, check, or channel
  names in the URL. Anyone with a link can view its status; treat the link as
  shareable access to that status, not as authentication. Detailed results require
  a dashboard login. The network overview summarises connection and login
  results across the checks; individual checks show their channel results and
  non-secret settings. The cooldown shows when a new check can be run.
  Old links containing `check`, `channel`, or `group` parameters
  no longer work; copy the new links from the dashboard. Link identifiers are
  stored in SQLite and its backup.
- The dashboard's **Settings** tab contains storage tests, import, and export.
  **Test storage connection** checks an existing writable SQLite
  or JSON file, or a PostgreSQL connection with a verified TLS certificate.
  This test does not save the supplied credentials, change the active SQLite
  storage, migrate data, or validate the JSON file as an IRCMonitor database.
  PostgreSQL requires its PHP PDO driver; MySQL testing is not available yet.

## Setup

1. Create the config at the default project-local path:

   ```sh
   mkdir -p .config/ircmonitor
   cp config.example.php .config/ircmonitor/config.php
   chmod 0640 .config/ircmonitor/config.php
   ```

   Or set `IRCMONITOR_CONFIG=/path/to/config.php` to use another location.
   The PHP process must be able to read it. For production, prefer a path
   outside the web root, and ensure the web server cannot serve project files.
   The project-local `.config/` directory is ignored by Git, but files already
   tracked remain tracked. Create the config from the example when setting up
   a new installation.

2. Create the SASL password file. It must be mode 0600:

   ```sh
   bash -c '
     umask 077
     read -r -s -p "SASL password: " password
     echo >&2
     if [ -z "$password" ]; then echo "Password must not be empty." >&2; exit 1; fi
     printf "%s" "$password" > "$HOME/.config/ircmonitor/linknet.sasl"
   '
   ```
   The file is read exactly as written, including any whitespace or newline.

3. Create the dashboard password hash and put it in `dashboard.password_hash`:

   ```sh
   bash -c '
     read -r -s -p "Dashboard password: " password
     echo >&2
     if [ -z "$password" ]; then echo "Password must not be empty." >&2; exit 1; fi
     printf "%s" "$password" | php -r '"'"'echo password_hash(stream_get_contents(STDIN), PASSWORD_ARGON2ID), "\n";'"'"'
   '
   ```
   Paste the complete hash into `dashboard.password_hash` as a single-quoted PHP
   string. The dashboard password is separate from the IRC SASL password. Do not
   paste either the password or its hash into chat.

4. Log in to the dashboard, add or edit a network, and select its mode:

   - **CLI:** run `php bin/check.php linknet`. It connects once, saves the
     result in SQLite, prints JSON to the terminal, and disconnects.
   - **PHP request:** click **Run check**. The PHP request connects once,
     saves the result, and disconnects. The web PHP process must be able to
     read that network's SASL file. The request can take up to 90 seconds;
     the web runtime may impose a shorter execution timeout.
   - **PHP worker:** start `php bin/worker.php` separately and leave it running.
     Use **Start worker monitor** and **Stop worker monitor** in the dashboard
     to control each worker-mode network. The worker starts one continuous
     monitor process per enabled network and reconnects on failure. A start
     request does not start the worker itself.

   The existing `php bin/monitor.php linknet` command still runs a standalone
   continuous monitor. CLI worker processes require `pcntl`.

The dashboard offers separate TLS/SSL and SASL on/off selectors per network.
TLS off explicitly enables unencrypted IRC; TLS failures never trigger a
downgrade. SASL over an unencrypted connection exposes authentication to
offline attacks. IRC username and real name are required by the protocol and
are available under advanced settings. An empty SASL account defaults to the
nick. When SASL is on, a readable password file is required.

The network form stores settings in SQLite, overriding the corresponding
network in the PHP config without editing it. SASL passwords are never entered
in the dashboard or stored in SQLite; specify an absolute path to the secret
file. The process performing the connection must own and read the 0600 file:
for PHP request mode this is the web PHP user, and for CLI or worker mode it is
the user running the command. Do not make the password file world-readable.
Avoid running more than one monitor for the same network and nick.

## Database and backup

Unless `database` is set to a custom path, the SQLite database is created as
`ircmonitor.sqlite` beside the active config file. The directory must be
writable by both the web PHP process and whichever user runs CLI or worker
commands. The database is the primary source of truth.

An automatic SQLite backup, `ircmonitor.sqlite.backup.sqlite`, is updated after
changes to networks, status, or events. When opening the database, missing
records are restored from the backup without overwriting existing records.
Restored status is marked disconnected until a new connection is made.
Backup errors are reported rather than silently ignored. The backup contains
network settings, status and events, but not the dashboard password hash or
SASL password file contents. A backup beside the database is not protection
against disk loss; copy it to a separate protected location as well.

## Permissions for the dashboard

Apache runs as `www-data`. The dashboard must read the config and the database.
Give the group read access to those files and keep the SASL file private:

```sh
sudo chgrp www-data .config/ircmonitor/config.php && chmod 0640 .config/ircmonitor/config.php
sudo chgrp www-data /path/to/database/dir && chmod 0770 /path/to/database/dir
```

The config is rejected if it is writable by the group or readable by others (mask 0027).
The SASL password file is rejected unless it is 0600 (mask 0077).

## Deployment warnings

- Do not place this project under a public web root. `.htaccess` denies access to the
  project root, but a safer layout is to point the vhost at `public/` only.
- The dashboard requires HTTPS. Plain HTTP requests are refused.
- Do not commit the config, the SASL file, or the database.

## Tests

```sh
php tests/run.php
php tests/monitor.php
php tests/backup.php
php tests/transport.php
```

Tests cover the RFC 7677 SCRAM vector, a simulated IRCv3/SASL exchange, classic
fallback, IRC message parsing, heartbeat handling, and state tracking. They do
use a local simulated TLS IRC server and do not contact an external network.

The login delay is not a shared rate limiter; restrict dashboard access until
additional brute-force protection is in place.
