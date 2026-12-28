# Changelog

All notable changes are listed here. The project follows [Semantic Versioning](https://semver.org/). Until 1.0, a minor version may change the public surface (settings, commands, hooks, abilities, REST routes, webhook payload); the changelog says so.

## 0.17.0 - 2026-12-28

### Added

- The journal records a passkey refused on the sign-in without a password of Portcullis (2.8 and later) as `login.second_factor_failed` with the reason `portcullis_passkey`. Nobody typed the password in that case: unlike `portcullis_code`, it does not mean the password leaked.

## 0.16.0 - 2026-12-15

### Added

- A `post-quantum-tls` check: in production, on an HTTPS home address, the scan asks whether the site accepts the hybrid post-quantum key exchange X25519MLKEM768. A site that does not fails with the severity `info`; no connection or no TLS 1.3 gives `unknown`. It connects to the home address only, and is off with `scanner.probes` (README, "Post-quantum key exchange", for what it does not tell). (#86)

## 0.15.0 - 2026-12-11

### Added

- `hardening.user_enumeration` steps aside when pollora/portcullis (2.5 and later) hides the accounts, which it does by default and in more places. The `user-enumeration` check then passes and says so; when the key is on as well, Site Health, its Info tab and `wp hornet status` say that it is ignored. With `PORTCULLIS_HIDE_ACCOUNTS=false`, `PORTCULLIS_ENABLED=false` or an older Portcullis, Hornet's filters work as before (#82).
- The journal names a sign-in confirmed with a passkey of Portcullis (2.5 and later), and a passkey added to an account, `passkey` instead of `other` (#79).

### Changed

- **`hardening.hide_version` is on by default.** Taking the generator tag out of the pages and the feeds breaks nothing, so Hornet now does it unless the configuration says `'hide_version' => false`. A site that says nothing of it, in `HORNET_CONFIG` or in the configuration of the application, loses the tag at the update. A configuration file of Pollora published before this version keeps the line `'hide_version' => false` of its time, so nothing changes there: set it to `true` or remove it to follow the new default. Every other hardening key stays off until it is turned on (#84).
- The `login-protection` check no longer says that pollora/portcullis stops account enumeration when its protection of the accounts is off (#82).

### Fixed

- The `xmlrpc` check no longer says XML-RPC is closed on a site out of production. WordPress 7.1 and later take `pingback.ping` out of XML-RPC there, and Hornet asked about that one method only, so it read the server as closed while the other methods still answered. Hornet now asks about a method of each family, and reads XML-RPC as closed only when none is left. The same mistake came from a plugin that takes out the pingbacks alone (#83).

## 0.14.1 - 2026-12-10

### Fixed

- Erasing the personal data of an account no longer deletes the last login date of another one when it is given an id below 1: WordPress reads a negative id as its absolute value, so such an id now erases nothing. The personal data eraser of WordPress gives the id of an existing account, so this was not reached through it (#76).

### Changed

- Development only, nothing to do on a project: static analysis passes with `php-stubs/wordpress-stubs` 7.2, through a stub of `translate_nooped_plural()` that accepts the messages Hornet builds at run time (#76).

## 0.14.0 - 2026-12-08

### Added

- Hornet works with the second factor of `pollora/portcullis` 2.3: the `two-factor` and `two-factor-coverage` checks, the enrollment gate and the journal.

### Changed

- The `two-factor` check proposes Portcullis rather than the Two-Factor plugin. The plugin keeps working.
- With the second factor of Portcullis on, the roles it requires are left to it; `two_factor.require_roles` only covers the others.

## 0.13.4 - 2026-12-04

### Fixed

- **A notification channel whose secret was missing turned the whole of Hornet off**: one environment variable or constant that was not set, or an `env()` that gave nothing, and the hardening, the headers, the login protections and the journal stopped with it, with only Site Health to say that the settings were wrong. Now that channel alone is left out: Site Health shows it as critical, `wp hornet notify` gives the reason, `notify run` exits with an error, and the messages waiting for it are kept. If a deployment of yours lacked such a variable, Hornet was off during that time. Other mistakes in the settings are still refused as before.

## 0.13.3 - 2026-12-04

### Changed

- The **Journal** tab speaks the language of the person: the filter of what is shown (logins, accounts, plugins…), the details of an event (`reason: incorrect_password` reads "Reason: wrong password"), the five roles of WordPress and "unknown account". The names of the events (`login.failed`) stay as they are, as in WP-CLI, which stays in English; so does anything Hornet did not write itself, such as the reason typed to set a finding aside.

## 0.13.2 - 2026-12-04

### Fixed

- The database check said "1 entries holding code were looked at" when it had looked at one: the sentence now has a singular, in every language.
- French: what a site "gives away" was translated as what it "delivers" (*livre*); it now reads *expose*. The apostrophes of the French file are all written the same way.

## 0.13.1 - 2026-12-03

### Fixed

- **The collection of CSP reports missed the reports of WebKit** (the engine of Safari): it posts to `report-uri`, as `application/csp-report`, a body written the way of the Reporting API, which was answered `400`. Both forms are now read. If you collect reports, the counts so far lack what these browsers refused.
- `wp hornet journal list` could not be narrowed to one account: its `--user` option is a global parameter of WP-CLI, which took it for itself, so **every account was listed**, with a warning. The option is now `--by=<id>`. `--user` keeps its WP-CLI meaning (the account the command runs as).

## 0.13.0 - 2026-12-02

### Added

- Collection of Content-Security-Policy reports on the site, **off by default** (`headers.csp.collect_reports`, `headers.csp.report_retention_days`, 30 by default, 1 to 90): the policy then sends browsers to `/?hornet-csp-report=1` (`report-uri`, and over HTTPS `report-to` with `Reporting-Endpoints`). Only counts are kept, by directive and refused source (keyword, scheme or origin): never a path, a query string, an IP address, a user agent or a script sample. The address anybody can write to is bounded: 64 KiB a request, 50 reports read, 60 requests in 10 minutes per network and 600 an hour in all, 100 kinds of violation.
- `wp hornet csp list` and `wp hornet csp clear --yes`; a **CSP reports** tab on the screen; a settings row.

## 0.12.0 - 2026-12-02

### Added

- `pagerduty` notification channel (PagerDuty Events API v2, `routing_key`, `eu` for the EU region): one incident per finding and site, `high` and `critical` only unless `min_severity` says otherwise. Incidents are not resolved by Hornet; a test message resolves itself.
- Periodic summary: a channel with `'digest' => 'daily'` or `'weekly'` gets, with the first scheduled audit of the day or week, every open finding, what is new, what now passes and how many checks could not be verified. Off by default. Not for `pagerduty`.
- Webhook: a summary is sent as `"event":"hornet.digest"` with a `digest` object (only to channels that ask for it).
- The settings view has a **Periodic summary** line, and `wp hornet notify status` a `digest` column when a channel has one.

## 0.11.1 - 2026-12-02

**Upgrade, then run a scan (`wp hornet scan`):** the file scan could report as clean some files it should report.

### Fixed

- The file scan reads the handler of `ob_start`, `Closure::fromCallable` and `new ReflectionFunction`: a command named there by a string is counted (`ob_start('system')`), and request input made callable there is reported (`ob_start($_GET['f'])`, `Closure::fromCallable($_POST['f'])`, a `ReflectionFunction` of it that is invoked at once).

## 0.11.0 - 2026-12-02

### Added

- On a multisite network, the **Journal** tab of the screen shows the journals of all the sites together, newest first, with the site of each line and a site filter. Super administrators only. Each site's `journal` settings and retention apply, and the view says what it did not reach (more than 100 sites, more than 1,000 events deep, a table it cannot read). New REST route `GET hornet/v1/journal/network`, on a network only.

### Fixed

- The table of the journal scrolls sideways on a narrow screen: its last columns could not be reached on a phone.

## 0.10.5 - 2026-12-01

**Upgrade, then run a scan (`wp hornet scan`):** the file scan could report as clean some files it should report.

### Fixed

- The file scan reads the callback of `array_reduce`, `preg_replace_callback` and `iterator_apply`: request input given there, or handed to a callback that runs it, is now reported, and a command named there by a string is counted.

## 0.10.4 - 2026-12-01

**Upgrade, then run a scan (`wp hornet scan`):** the file scan reported honest plugin code as high, and missed a callback taken from the request.

### Fixed

- The file scan knows where each function takes its callback. `array_filter($_POST['ids'])`, `usort($_POST['items'], 'cmp')` and `array_walk($_GET, 'trim')` are no longer reported: the request input is the data there.
- The file scan now reports request input given as the callback of `array_filter`, `array_walk`, `usort`, `uasort` and `uksort` (`array_filter($list, $_GET['f'])`), a named `callback:` argument included, and counts a command named there by a string.
- The file scan no longer takes `new System(…)`, `new Exec(…)`, `function &exec()` or an attribute such as `#[System]` for a call of the function of that name.
- A parenthesis written inside a string that interpolates no longer ends the arguments of a call for the file scan.

## 0.10.3 - 2026-12-01

**Upgrade, then run a scan (`wp hornet scan`):** the file scan could report as clean some files it should report. Fixes in what it reads and in what it keeps between two runs.

### Fixed

- The PHP rules of the file scan read the different ways of writing a function or a variable name consistently, request input included: more of them than in 0.10.2, not all (a name that is computed is still not followed).
- The file scan no longer takes a method called with `?->` for a function of PHP.
- The file scan ends an `include` written without a `;` at the closing `?>` tag, instead of reading the request input of the statements that follow as its file name.
- Development only: `antecedent/patchwork` is required at commit `d588654` of its `master` branch (antecedent/patchwork#235), aliased as 2.2.6, so that a mutation run no longer counts crashing tests as caught mutants. Temporary, until the next Patchwork release.
- An ntfy topic address written with a trailing slash now posts to the server, not to the topic's own address.
- A file name that is not valid UTF-8 is now kept between two runs of a scan, and shown in notifications and in the JSON output of the commands.

## 0.10.2 - 2026-11-27

**Upgrade if Hornet runs on a multisite network.** Two things change there: the login locks made before the upgrade are forgotten, and super administrators are now covered by `two_factor.require_roles` when it names `administrator`, so one without a second factor is sent to set it up.

Fixes for multisite networks, tried on one for the first time. **Upgrade if you run Hornet on a network.**

### Changed

- On a network, the login throttle counts, locks and unlocks for the whole network. Locks made before the upgrade are forgotten.
- On a network, `two_factor.require_roles` with `administrator` applies to the super administrators, with or without a role on the site, and the audit counts them (second factor, application passwords).
- On a network, `wp hornet scan` is refused on a site that is not the main one.

### Fixed

- On a network, the `file-editor` check said that the editor was disabled whatever the settings.
- On a network, a scan run as another site wrote what it saw of that site over the result of the network.
- On a network, the journal now says that an account was added to a site, removed from one or deleted from the network, and writes what is done to another site in that site's journal. Taking an account off a site is no longer written as its deletion.
- On a network, the journal table of a deleted site is dropped even when the journal is off on the site it is deleted from.
- The index of the REST API (`/wp-json/`) no longer lists the route of the `hornet/v1` namespace itself.

## 0.10.1 - 2026-11-27

Bug fixes. **Upgrade if you rely on the scheduled scan or on notifications:** in 0.9.0 and 0.10.0 a run that died could stop all the following ones. A lock left that way is taken over by the first run after the upgrade; there is nothing to do by hand.

### Fixed

- A journal the database cannot read is no longer taken for an empty one: the checks on new and dormant administrators say they could not run, and the screen, `wp hornet journal`, the ability and the privacy export report the failure.
- The lock of a scan or of a notification run that died is taken over after ten minutes, as intended: it was only seen as old within the request that had set it, since the database gives the time back as text, so a crashed run could hold its job for good.
- A waiting notification whose stored creation date is damaged is dropped like any other damaged entry, instead of making every retry fail.
- Damaged data is no longer read in part or ends in a fatal error: a damaged cache of the OSV answers is asked again instead of passing for fewer or no vulnerabilities; a journal line gives only the details an event may hold; a database row that cannot be read makes the content scan say so; a `pollora.hornet` configuration that is not an array is reported in Site Health.

## 0.10.0 - 2026-11-27

### Before you upgrade

- The scan now sends the **folder name** of each plugin to `api.wordpress.org`, to tell whether it was closed or left behind. `'disabled_checks' => ['abandoned-plugins']` stops it.
- With the journal on, a refused second factor is `login.second_factor_failed`, no longer `login.failed`: update an alert or a filter that counts `login.failed`.

### Added

- `hardening.restrict_rest_api` (off by default): the REST API answers 401 to a visitor who is not logged in, with an allow list (`hardening.rest_api_allow`) on top of the defaults. The `user-enumeration` check follows it.
- A Hornet section in **Tools > Site Health > Info** (version, what is turned on, last scan, score). What is turned on and the score are private: they are left out of the copy.
- The scan reports plugins that WordPress.org has closed (high) or that had no release there for two years or more (low): the `abandoned-plugins` check. It sends the folder name of each plugin to `api.wordpress.org`; `disabled_checks` stops it.
- Known vulnerabilities of the Composer packages of the project, asked to OSV: the `composer-vulnerabilities` check, off until `vulnerabilities.composer` (new setting) and `vulnerabilities.enabled` are both on. Only the packages installed from packagist.org are sent.
- Two-factor events in the journal (Two-Factor plugin): `login.second_factor_passed`, `login.second_factor_failed`, `user.second_factor_enabled`, `user.second_factor_disabled`.

### Changed

- The settings row of the notification channels (screen and Site Health) says how often the audit runs in words (`1 channel, no scheduled audit`), translated, instead of `1, off`, which read as a channel turned off.
- The settings row of the scheduled scan says its frequency in words (`once a day`), translated, instead of the raw `daily`; when it is not scheduled it reads `Off` only, no longer `Off` then `off`.
- With the journal on, a refused second factor is `login.second_factor_failed` (see above); a `login.success` that still has a second factor to pass says `second_factor: pending`.

## 0.9.0 - 2026-11-26

First published version. Security for WordPress (classic, Bedrock, Pollora): Hornet reads, tells what to fix and how, and changes nothing until you ask it to.

### Audit and score

- Checks of the configuration (keys and salts, debug and PHP errors, HTTPS, file editor and file changes, `wp-config.php` permissions, PHP and WordPress versions, XML-RPC, user enumeration, open registration), of the accounts (default `admin`, two-factor, application passwords, new and dormant administrators), of plugins and themes (updates, inactive ones) and, on Pollora only, of the Laravel application (`APP_KEY`, `APP_DEBUG`, Debugbar).
- A security score (0 to 100, grade A to F) with what to fix first. A finding can be set aside, with a written reason.
- The same findings in **Tools > Security**, Site Health, `wp hornet status` and, on Pollora, `pollora:doctor`.

### Scan

- Core, plugin and theme files compared with WordPress.org or with a first look; suspicious files; disguised JavaScript in the database; files the site gives away; security headers of the home page; known vulnerabilities (opt-in: the names and versions are sent).
- On demand, from the screen or `wp hornet scan`, or scheduled. Resumable on a time budget. It never changes, deletes or quarantines anything.

### Protection (all off until turned on)

- Hardening (XML-RPC, user enumeration, version, file editor), security headers and a Content-Security-Policy (report-only or enforced), a login throttle when `pollora/portcullis` is not there, breached-password refusal, session lifetime, two-factor required by role (with the Two-Factor plugin).
- `wp hornet server-config nginx|apache|htaccess` prints web server rules; it writes nothing.

### Telling

- Notifications (e-mail, Slack, Microsoft Teams, Discord, Telegram, ntfy, signed webhook), de-duplicated and rate limited.
- An activity journal (opt-in), with the source of each request, retention and the WordPress privacy tools.
- Abilities for AI agents (opt-in, reading and writing separately).
- Screen and server texts in 12 languages besides English.

### Known limitations

- The translations are machine-made and have not been reviewed.
- Not verified: multisite on a real network (the integration suite runs a single site), Windows.
- On a network, the scan reads the tables of the main site only.
- The login throttle: its counters are not atomic (a burst can get a few tries more); a site behind a CDN that is not listed in `network.trusted_proxies` can lock visitors who share an edge address (the audit says so).
- Requiring two-factor sends browsers to their profile; it does not gate the REST API or XML-RPC.
- The database scan does not read post meta, nor the middle of a text longer than 256 KB; it is not a signature-based malware scanner.
- The scan that the screen asks for runs in the scheduled tasks of WordPress: where `DISABLE_WP_CRON` is set (Pollora), the server needs a cron.
