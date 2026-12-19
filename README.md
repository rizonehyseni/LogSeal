<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo-lockup-dark.svg" />
    <img src="docs/logo-lockup.svg" alt="LogSeal" width="340" />
  </picture>
</p>

<p align="center">
  <img alt="1st place, BlockJump Open Innovation Challenges 2026" src="https://img.shields.io/badge/%F0%9F%8F%86%201st%20place-BlockJump%20Open%20Innovation%20Challenges%202026-d4a017?style=for-the-badge" />
</p>

<p align="center">
  <b>Security logs that nobody can quietly edit, and threat alerts that partners can check without seeing your logs.</b>
</p>

<p align="center">
  <img alt="Compellio Registry API" src="https://img.shields.io/badge/Compellio-Registry%20API-1f6feb?style=flat-square" />
  <img alt="STIX 2.1 over TAXII 2.1" src="https://img.shields.io/badge/STIX%202.1-TAXII%202.1-444?style=flat-square" />
  <img alt="Node.js 20 or newer" src="https://img.shields.io/badge/Node.js-20%2B-444?style=flat-square" />
  <img alt="TypeScript" src="https://img.shields.io/badge/TypeScript-strict-444?style=flat-square" />
  <img alt="License MIT" src="https://img.shields.io/badge/license-MIT-444?style=flat-square" />
</p>

<p align="center">
  <a href="https://drive.google.com/file/d/1nlaMkckYj95eELAtY-yiwbC3NI_lVNVv/view?usp=sharing"><b>Demo video</b></a> &nbsp;&middot;&nbsp;
  <a href="https://drive.google.com/file/d/10lKDNnRcatG4bM4-CvnOSFMqwE3BMmnm/view?usp=sharing"><b>Report (PDF)</b></a> &nbsp;&middot;&nbsp;
  <a href="#run-it">Run it</a> &nbsp;&middot;&nbsp;
  <a href="#demo-in-six-steps">Demo</a> &nbsp;&middot;&nbsp;
  <a href="#a-tour-of-the-dashboard">Screenshots</a> &nbsp;&middot;&nbsp;
  <a href="#how-it-uses-the-compellio-registry-api">Registry API</a> &nbsp;&middot;&nbsp;
  <a href="#limits-of-this-proof-of-concept">Limits</a>
</p>

![LogSeal dashboard](docs/screenshots/overview.png)

LogSeal seals every batch of security log lines as a version of a Tokenised Asset Record (TAR) through the Compellio Registry API. A verifier reads the checksums straight from each TAR's smart contract and names every line that was changed, deleted or inserted after sealing. When LogSeal detects a brute-force attack, it publishes a STIX 2.1 indicator through BCBCTI, and the indicator points to the sealed log lines that prove it.

**[Watch the 2-minute demo video](https://drive.google.com/file/d/1nlaMkckYj95eELAtY-yiwbC3NI_lVNVv/view?usp=sharing)** &nbsp;&middot;&nbsp; **[Read the report (PDF)](https://drive.google.com/file/d/10lKDNnRcatG4bM4-CvnOSFMqwE3BMmnm/view?usp=sharing)**

> 🏆 **Winning project: LogSeal won first place at the BlockJump Open Innovation Challenges 2026 (Challenge 3: Cybersecurity).**

Built for the BlockJump Open Innovation Challenges 2026, Challenge 3: Cybersecurity, by team Snack Overflow (Rizonë Hyseni, Siona Mustafa). It uses the [Compellio Registry API](https://github.com/compellio/DCAP.Web) and [BCBCTI](https://github.com/compellio/bcbcti).

## Contents

- [What it does](#what-it-does)
- [A tour of the dashboard](#a-tour-of-the-dashboard)
- [How it works](#how-it-works)
- [Run it](#run-it)
- [Demo in six steps](#demo-in-six-steps)
- [Tests](#tests)
- [Features in detail](#features-in-detail)
- [How it uses the Compellio Registry API](#how-it-uses-the-compellio-registry-api)
- [Configuration](#configuration)
- [Limits of this proof of concept](#limits-of-this-proof-of-concept)
- [Project layout](#project-layout)

## What it does

| | |
|---|---|
| **Seals logs on a blockchain** | Every 8 lines, or every 30 seconds, a batch of salted line fingerprints becomes a new TAR version. The chain holds the checksum, never the log. |
| **Pinpoints tampering** | The verifier reads each checksum from the TAR contract and names the exact line that was changed, deleted, inserted or reordered. It runs on its own every 15 seconds. |
| **Finds silence** | An empty heartbeat is sealed when nothing happens, so a stopped logger shows up as a missing period on the chain. |
| **Detects attacks** | A brute-force rule plus correlation signals (brute force succeeded, privileged action after it, off-hours login). |
| **Shares proof, not logs** | Alerts go out as STIX 2.1 indicators through BCBCTI. A partner checks them against the chain and sees only the evidence lines. |
| **Works with an auditor** | One-line proof files, incident evidence packages and an audit report, all checkable with the chain alone. |
| **Connects to existing tools** | Events from Microsoft Sentinel, Splunk, Elastic, Windows and SSH logs, through one ingest endpoint and a setup wizard. |

## A tour of the dashboard

Screenshots from a local run: simulated traffic, one brute-force attack, then the attacker edits the log file.

### Overview

Integrity status, activity, top sources, threat alerts and the sealed batches on one screen. Click any log line for its proof.

![Overview](docs/screenshots/overview.png)

### Integrity

Every batch checked against the checksum on the chain. The gauge has one segment per sealed batch.

![Integrity page](docs/screenshots/integrity.png)

### Security log

The full log with quick filters: failed logins, changed lines, events from a SIEM, lines not sealed yet.

![Security log](docs/screenshots/security-log.png)

### Threat alerts

Each alert with its evidence lines, its TAR on the chain, its risk signals and the STIX indicator shared through BCBCTI.

![Threat alerts](docs/screenshots/alerts.png)

### Sealed batches

Lines per batch, and every batch as a version of the stream's TAR, linked to the one before it.

![Sealed batches](docs/screenshots/batches.png)

### When someone edits the log

The attacker rewrites two lines and deletes one. Within 15 seconds the automatic check reports it, the batch turns red and the log names the lines.

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/tampered-integrity.png" alt="Integrity page after tampering" /></td>
    <td width="50%"><img src="docs/screenshots/tampered-log.png" alt="Changed lines in the security log" /></td>
  </tr>
  <tr>
    <td>The gauge and the batch table show the tampered batch.</td>
    <td>The <i>Changed lines</i> filter shows exactly which lines.</td>
  </tr>
</table>

![Integrity findings](docs/screenshots/findings.png)

<details>
<summary><b>More screens: incident timeline, line proof, proof check page, log sources, audit report</b></summary>

<br>

**Incident timeline.** The attacker's events in order, each with its seal status.

![Incident timeline](docs/screenshots/incident.png)

**Proof for one line.** The line, its sealed fingerprint and the on-chain checksum of its batch, without disclosing any other line.

![Line proof](docs/screenshots/proof.png)

**Proof check page.** A single HTML file that checks a proof or evidence package against the chain, without LogSeal or the Registry.

![Proof check page](docs/screenshots/verify-page.png)

**Log sources.** Every source that sends events, with its status, and a wizard to add Sentinel, Splunk, Elastic, JSON, SSH or journald.

![Log sources](docs/screenshots/log-sources.png)

**Audit report.** A printable report of every batch, gap and shared alert.

![Audit report](docs/screenshots/audit-report.png)

**Overview after tampering.**

![Overview after tampering](docs/screenshots/tampered-overview.png)

</details>

## How it works

```mermaid
flowchart LR
  subgraph Sources
    A[SSH log / journald]
    B[SIEM: Sentinel, Splunk, Elastic]
    C[Windows forwarder]
  end
  A & B & C --> L[LogSeal<br/>append-only log]
  L -->|batch of fingerprints<br/>POST / PUT TAR| R[Compellio<br/>Registry API]
  R -->|checksum| K[(TAR smart contract<br/>on chain)]
  L -->|brute force detected<br/>STIX 2.1 indicator| X[BCBCTI<br/>TAXII 2.1]
  X --> R
  V[Verifier] -->|getChecksum| K
  V -->|stored payload| R
  V -->|log lines| L
  P[Partner / auditor] -->|proof file| K
```

How the verifier decides that a line is intact:

```mermaid
sequenceDiagram
  participant V as Verifier
  participant C as TAR contract
  participant R as Registry API
  participant L as Log file
  V->>C: totalVersions()
  loop every version
    V->>C: getChecksum(version)
    V->>R: GET canonicalized payload
    V->>V: SHA-256(payload) equals checksum?
    V->>L: read the batch's lines
    V->>V: SHA-256(JCS(line)) equals sealed fingerprint?
  end
  V-->>V: report changed, deleted, inserted lines and gaps
```

<details>
<summary><b>Architecture diagram</b></summary>

![LogSeal architecture](docs/architecture.png)

</details>

## Run it

You need Docker with Docker Compose, and Node.js 20 or newer.

```bash
git clone https://github.com/rizonehyseni/LogSeal.git
cd LogSeal
mkdir -p data/registry          # the Registry stores its records here
docker compose up -d            # BCBCTI, Registry API, local chain, explorer
npm install
npm start
```

Open http://localhost:3000.

The first `docker compose up` downloads the images, which takes a few minutes. The stack uses the ports from Compellio's guide: 8080 (BCBCTI), 6060 (Registry API), 8545 (local chain) and 5100 (explorer). If one of them is taken on your machine, change the left-hand port in `docker-compose.yml` and set `CHAIN_RPC`, `BCBCTI_URL` or `EXPLORER_URL` to match.

## Demo in six steps

1. **Start traffic.** Simulated staff activity is written to `data/logs/auth.log`. Every 8 lines, or after 30 seconds of silence, LogSeal anchors a batch or an empty heartbeat as a new version of the stream's TAR. Verification reports a gap after two missed intervals. Gap times use the app clock, so they are tamper-evident records rather than trusted timestamps.
2. **Simulate attack.** Failed logins on the admin account from one IP, a successful login, a data export and a new owner account. After 5 failures LogSeal seals the evidence and sends a STIX indicator to BCBCTI. Click **Investigate** on the alert for the incident timeline: the attacker's events in order, each with its seal status, plus the alert and the integrity checks. Click **Verify as partner** to check the alert as another organisation would.
3. **Verify against blockchain.** Every batch is checked against its on-chain checksum. All green. LogSeal also runs this check on its own every 15 seconds, so nobody has to press the button for tampering to be found. Verification only reads: lines not sealed yet are listed as unchecked, never sealed by the check.
4. **Edit the log file.** The attacker comes back later and makes the successful login look internal and deletes the account creation. (The demo seals any pending lines first, as if the next seal had already happened.) Within 15 seconds the automatic check reports it and names the exact lines. Click a finding to jump to its line, or click the attacker's IP in the alert to show only that IP's lines. It also reports lines that were inserted, moved out of order, or damaged so they no longer parse.
5. **Stop logging.** The attacker stops the logging agent: nothing is logged or sealed. Wait a minute or more, restart logging, and verify: LogSeal reports the period with no seal. While idle, LogSeal seals an empty heartbeat batch every 30 seconds, so a gap in the anchors on the chain means sealing was stopped. The gap is measured with the block timestamps of the anchors, so batches added later with invented times cannot fill it.
6. **Rewrite stored records.** The attacker, now with admin rights, also rewrites LogSeal's copy and the Registry's stored copy of the sealed batches so they match the edited log. Verify again: the stored records no longer match the checksums on the chain, which nobody can change.

Click any log line for an auditor proof: that line, its sealed fingerprint and the on-chain checksum of its batch, with no other line disclosed. **Download proof file** saves it as JSON that anyone can check with access to the chain alone, without LogSeal or the Registry:

```bash
npm run verify-proof -- logseal-line-42.proof.json
```

Or open http://localhost:3000/verify.html and drop the file in. That page is a single self-contained HTML file: it computes the fingerprints in the browser and reads the checksum from the TAR contract over JSON-RPC, without contacting LogSeal or the Registry. It can be hosted anywhere or opened by an auditor on their own machine.

### Incident evidence package

When an alert is registered, LogSeal also captures an evidence package: the STIX indicator, the alert's TAR record, the original evidence lines and the batch records they were sealed in. Download it from the alert with **Download evidence package**. It is what a company hands to an auditor or investigator after an incident.

The package is captured at detection time, so it stays valid even if the attacker later edits or deletes those lines from the log. Check it against the chain, without LogSeal or the Registry:

```bash
npm run verify-evidence -- logseal-evidence-203.0.113.66.json
```

or drop it into http://localhost:3000/verify.html. The check confirms that the alert record matches its on-chain checksum, the indicator matches the hash BCBCTI anchored, and every evidence line is named in the alert and sealed in a batch that matches its on-chain checksum.

The full check also runs without the dashboard:

```bash
npm run verify      # exit code 1 if anything was tampered with
```

## Tests

With the Docker stack running:

```bash
npm test
```

Stop LogSeal (`npm start`) before running the tests: DCAP.Web accepts one registration at a time, and the tests and a running LogSeal would write to it at once.

The tests seal real batches through the Registry API, tamper with the log in each way the verifier knows (modified, deleted, inserted, reordered and damaged lines, a forged copy of a record, an edited proof file) and check that each one is reported. They are skipped when the Registry is not reachable.

## Features in detail

Click a feature to read how it works.

<details>
<summary><b>Detection: one fixed rule plus correlation signals</b></summary>

The brute-force rule (5 failed logins from one IP within 60 seconds) raises the alert. On top of it, three deterministic correlation rules add risk signals, each tied to the sealed line it rests on, and recorded when the line arrives, so a later edit of the log cannot remove them:

- **Brute force succeeded:** a successful login from the attacking IP. The alert becomes **Critical**.
- **Privileged action after that login:** a data export or a new account within 5 minutes of it.
- **Login outside working hours** (`WORK_HOURS`, default `6-22`, server time). Without an attack behind it, this is a low-priority signal, at most one per user per day.

Signals appear on the alert card and in the incident timeline, and are posted to the webhook as `threat.signal`.

</details>

<details>
<summary><b>Audit report</b></summary>

**Audit report** in the dashboard header runs a fresh, read-only check and opens a printable report: every batch with its TAR version, line range, seal time, on-chain checksum, whether the stored record and the chain link match, and the changes found; the periods with no seal; and the alerts shared through BCBCTI. Print it to PDF for an auditor, or download the same data as JSON (`/api/audit-report?format=json`).

</details>

<details>
<summary><b>Events from a SIEM: Microsoft Sentinel, Splunk, Elastic</b></summary>

LogSeal adds an integrity layer to the security tools a company already runs; it does not replace its SIEM. Besides reading SSH logins itself, it accepts events from a SIEM or log pipeline on `POST /api/ingest`: one event, a list, or `{"events": [...]}`. A normaliser maps the common field names of Sentinel (`TimeGenerated`, `UserPrincipalName`, `IPAddress`, `ResultType`), Elastic (`@timestamp`, `user.name`, `source.ip`, `event.action`), Splunk and Windows event ids (4624, 4625, 4720), and plain JSON (`event_type`, `username`, `source_ip`) to a LogSeal line. From there the existing engine takes over: detection, batching, sealing through the Registry and verification.

```bash
INGEST_TOKEN=change-me npm start
curl -X POST "http://localhost:3000/api/ingest?source=sentinel" \
  -H "Authorization: Bearer change-me" -H "Content-Type: application/json" \
  -d '{"event_type":"failed_login","username":"admin","source_ip":"192.168.1.50","timestamp":"2026-12-13T10:30:00Z"}'
```

In PowerShell, set the token before starting LogSeal with `$env:INGEST_TOKEN = 'change-me'; npm start`. If port 3000 is already occupied, use `$env:PORT = '3001'; npm start` and send events to port 3001 instead.

The response lists the sequence number of each accepted line, the reason for each rejected event, and any duplicates.

</details>

<details>
<summary><b>Intake and recovery</b></summary>

LogSeal flushes each accepted event to its local append-only log before acknowledging it. Source-scoped event IDs are stored as hashes on the log entries, so retries can be recognised after a restart; without an event ID, deduplication needs an original timestamp. At startup, LogSeal rebuilds its recent delivery keys and recovers the next sequence number from readable log entries. Invalid state JSON stops startup with an error instead of silently starting a new stream.

If the Registry is temporarily unavailable, accepted events remain in the local log as an unsealed backlog. LogSeal retries sealing with exponential backoff, up to 60 seconds. **Log sources still need their own durable queue and retry policy when LogSeal itself is unavailable**; the HTTP endpoint cannot accept data while the process is down. Back up the `data` directory, and for production feeds use a collector with a persistent sending queue.

The **Log sources** panel reports pending events and the oldest pending age, last receipt and seal times, Registry retry state, and event validation rejections per source. `GET /api/sources` returns the same health data for monitoring.

SIEM pipelines resend events, and send old ones late. A resent event is recognised by its own id (`event.id`, `EventRecordID`, `_id`, ...) or, without one, by its content and original time, and is answered with the line it already has, so nothing is logged twice and a retry cannot fake a brute-force attack. An event without an id or a time is never merged, because two identical failed logins can be two real attempts. LogSeal keeps arrival order: a late event cannot be inserted into a batch that is already sealed without breaking the tamper evidence. Events more than 10 minutes old are sealed and marked `late`, but skip live detection, so a backlog re-sent after an outage does not look like an attack happening now. The last 50,000 delivery keys are restored from the log after a restart; retries older than that window may be accepted again. The line time is when LogSeal received the event, the moment it became protected; the original event time is kept in the line's detail. Without `INGEST_TOKEN`, the endpoint only works while LogSeal listens on this machine alone.

Where to take events from matters. LogSeal protects what it receives: events forwarded from the original sources, in parallel with the SIEM, give stronger evidence than events exported from the SIEM after processing. Connectors that stream from Sentinel (Event Hubs), Splunk (HEC forwarding) or Elastic (Logstash) are the next step; they only need to post to this endpoint.

**Windows Security log forwarder**

On Windows, run the included forwarder from an elevated PowerShell window. It follows new Security log events 4624 and 4625, keeps a disk-backed queue and cursor under `%ProgramData%\LogSeal\forwarder`, and retries delivery when LogSeal is temporarily unreachable. The first run also queues login events from the last 10 minutes; older events are treated as late and do not contribute to live brute-force detection. If a Windows event has no remote IP, the forwarder records the computer's local IP and marks it as **host IP** in the log. Host-IP fallbacks are not used for attacker alerts or the Top sources chart.

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\tools\windows-security-forwarder.ps1 -Endpoint "http://127.0.0.1:3001/api/ingest?source=windows-security"
```

Use port 3000 if that is where LogSeal is listening. If `INGEST_TOKEN` is set, the forwarder reads it from the environment or accepts `-Token`. Rejected payloads are kept in `rejected.jsonl` beside the queue for review. For a real brute-force alert, LogSeal needs five fresh failed logins (4625) from the same reported IP within 60 seconds; successful logins (4624), missing IPs, and older replayed events do not meet that rule. Verify the source and its rejected count in **Log sources**.

**Sending events from an application**

Any server-side application that can make an HTTP request can send security events. Call the endpoint when the app records a security-relevant action, such as an authentication result, account change or privileged operation. Use a stable, unique event ID so retries are deduplicated, and send the actual client IP; never send passwords, tokens, or full request bodies.

```js
await fetch("http://127.0.0.1:3000/api/ingest?source=my-app", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({
    event_type: "failed_login",
    username: accountName,
    source_ip: clientIp,
    timestamp: new Date().toISOString(),
    event_id: requestId,
    detail: "Application login failed",
  }),
});
```

In an Express app, `clientIp` can come from `req.ip` when the app is directly exposed, or from a proxy-aware `req.ip` after configuring only your trusted reverse proxy. Do not trust arbitrary `X-Forwarded-For` values from the public request. Common IP aliases such as `remoteAddress`, `client.address`, `source.address`, `source.ip`, and `IpAddress` are also normalized.

For an app on another machine, configure `INGEST_TOKEN`, bind LogSeal to a reachable interface, and protect the connection with HTTPS. The app should enqueue the event durably and retry if LogSeal is unavailable; do not silently drop logging errors or block a user login request indefinitely. Check `/api/sources` for accepted-source health and sealing backlog.

</details>

<details>
<summary><b>Log sources</b></summary>

**Log sources** in the header lists every source that sends events: the SSH reader (`LOG_SOURCE`), the demo traffic, and every name that posts to `/api/ingest?source=...`, with its status and last event. Pushed sources (SIEM feeds) are *Connected* when they sent something in the last 2 minutes, *Delayed* up to 10 minutes, then *Disconnected*. The SSH reader follows a file, so it shows *Listening* while LogSeal runs, however quiet the server is. **Add log source** opens a short wizard: pick Sentinel, Splunk, Elastic, any JSON source, an SSH log file or the systemd journal; it shows the endpoint and an example event in that platform's field names (or the restart command for SSH), adds the source, and sends a real test event to check the connection end to end. A sidebar or other page can open the panel with `window.openSources()`.

</details>

<details>
<summary><b>Notifications to Slack, Teams or a SIEM</b></summary>

Set `ALERT_WEBHOOK_URL` and LogSeal POSTs JSON there for every threat alert (`threat.alert`, with the STIX indicator and its BCBCTI TAR id) and for every new integrity finding from a check (`integrity.violation`). Each event has a `text` field, so a Slack or Teams incoming webhook shows it as a message as it is; a SIEM HTTP collector gets the structured fields as well.

```bash
ALERT_WEBHOOK_URL=https://hooks.slack.com/services/... npm start
```

</details>

<details>
<summary><b>Real SSH logins</b></summary>

LogSeal can read real SSH login attempts alongside the simulator. Set `LOG_SOURCE` to the file sshd writes to, or to `journald` on systems that log SSH only to the systemd journal:

```bash
sudo apt install openssh-server
sudo usermod -aG adm $USER           # read access to /var/log/auth.log; log out and back in
LOG_SOURCE=/var/log/auth.log npm start
# or: LOG_SOURCE=journald npm start  (your user needs to be in the systemd-journal group)
```

Then try `ssh admin@localhost` and type a wrong password five times. LogSeal reads each `Failed password` and `Accepted` line from sshd, seals it like any other log line, and raises a brute-force alert for the source IP through BCBCTI. It reads only new lines, and follows the file when it is rotated.

</details>

## How it uses the Compellio Registry API

| What | How |
|---|---|
| TAR Profile | On first start LogSeal registers a JSON-LD profile for `SealedLogBatch` (`POST /api/v1/TAR`). Every batch names it in `@context`. |
| One TAR per log stream | The first batch creates the stream's TAR (`POST`); every later batch is a new version of it (`PUT /api/v1/TAR/{id}`). |
| Hash chain | Each batch carries the checksum of the batch before it, so a removed or reordered batch breaks the chain. |
| Salted line fingerprints | Each log line has a random nonce, and the batch stores `SHA-256(JCS(line))` per line. The record reveals nothing about the log content. |
| Canonical payloads | LogSeal sends every payload in RFC 8785 (JCS) form, so `SHA-256(JCS(payload))` equals the on-chain checksum and anyone can recompute it. |
| Independent verification | The verifier asks the contract how many versions exist (`totalVersions`), reads each checksum (`getChecksum`), fetches the stored payload text (`GET /api/v1/TAR/version/canonicalized/{id}:{version}`) and compares. It trusts neither the Registry nor LogSeal's own state. |
| One write at a time | DCAP.Web does not support parallel registrations, so all writes go through one queue, and LogSeal pauses its own writes while BCBCTI registers an alert. |

### BCBCTI

Alerts are STIX 2.1 `indicator` objects sent over TAXII 2.1 (`POST /api/collections/default/objects`). LogSeal follows the TAXII status until it is complete, reads the TAR id from the collection manifest (`x_bcbcti_registry_tar_id`) and stores it with the alert. The custom property `x_logseal_evidence` lists the stream TAR, and the sequence number, batch version and fingerprint of every evidence line. Each indicator also carries a `confidence` (higher with more failed logins), a `valid_until` date so partners stop acting on it after 30 days, and its MITRE ATT&CK classification (credential access, T1110.001 Password Guessing).

A partner verifies an alert in two parts:

1. The alert's TAR payload hashes to its on-chain checksum, and the STIX Artifact in it carries `SHA-256(JCS(indicator))`.
2. Each evidence line matches its fingerprint in a sealed batch, and that batch matches its on-chain checksum.

### What we found while building

- **The Registry hashes the request body as sent; it does not canonicalise it.** `{"type":"test","hello":"world"}` and the same object with sorted keys get different checksums. See `RestApi/Models/V1/TAR.cs` in DCAP.Web. LogSeal canonicalises before sending, so the guide's `SHA-256(JCS(payload))` rule holds.
- **BCBCTI writes the artifact hash in base64**, not hex, and stores its TAR payload with .NET escapes such as `+`. Verifying it means hashing the stored text from the `canonicalized` endpoint, not a re-serialised copy.
- **BCBCTI finishes registrations on a 5-minute timer by default.** `docker-compose.yml` sets `BCBCTI__Ingestion__ReconciliationFrequency` to 5 seconds.
- **The BCBCTI manifest ignores the `match[id]` filter**, so LogSeal reads the full manifest.
- **The current DCAP.Web compose file serves the API on port 6060**, not 8080 as the Getting Started guide shows.

## Configuration

All settings are environment variables with working defaults for the local stack.

<details>
<summary><b>All environment variables</b></summary>

| Variable | Default | Purpose |
|---|---|---|
| `PORT` | `3000` | Dashboard and API port |
| `HOST` | `127.0.0.1` | Interface to listen on. Only this machine can reach the dashboard unless you change it |
| `DEMO_CONTROLS` | `true` | Set to `false` to remove the traffic, attack, tamper and reset controls |
| `REGISTRY_URL` | `http://127.0.0.1:6060` | Compellio Registry API |
| `CHAIN_RPC` | `http://127.0.0.1:8545` | Chain the Registry writes to, read directly by the verifier |
| `EXPLORER_URL` | `http://127.0.0.1:5100` | Block explorer for contract links |
| `BCBCTI_URL` | `http://127.0.0.1:8080/api` | BCBCTI TAXII server |
| `BCBCTI_ENABLED` | `true` | Set to `false` to run without BCBCTI |
| `BATCH_SIZE` | `8` | Log lines per sealed batch |
| `SEAL_INTERVAL_SECONDS` | `30` | Also seal a partial batch once its oldest line is this old, and seal an empty heartbeat when nothing was logged for this long. `0` turns both off |
| `VERIFY_INTERVAL_SECONDS` | `15` | The server checks the whole stream against the chain this often. `0` turns it off (the Verify button still works) |
| `WORK_HOURS` | `6-22` | Working hours for the off-hours login signal, server time |
| `INDICATOR_VALID_DAYS` | `30` | Shared STIX indicators expire after this many days (`valid_until`) |
| `INGEST_TOKEN` | unset | Token for `POST /api/ingest`; required when LogSeal listens on the network |
| `ALERT_WEBHOOK_URL` | unset | POST threat alerts and new integrity findings here as JSON |
| `GAP_GRACE_SECONDS` | `15` | A sealing gap is reported when two anchors are more than 2 x the seal interval plus this apart |
| `BRUTE_FORCE_THRESHOLD` | `5` | Failed logins from one IP that raise an alert |
| `BRUTE_FORCE_WINDOW_SECONDS` | `60` | Window for the rule above |
| `LOG_SOURCE` | unset | Real SSH logins: a file sshd writes to (e.g. `/var/log/auth.log`) or `journald` |
| `STREAM_NAME` | `<hostname>/ssh` with `LOG_SOURCE`, else `demo/auth.log` | Name of the sealed log stream |
| `REGISTRY_DATA_DIR` | `data/registry` | Registry data folder, used only by the "Rewrite stored records" demo |


</details>

<details>
<summary><b>Running on the Etherlink Shadownet testnet</b></summary>

Create a new wallet for this only, fund it from the faucet at shadownet.faucet.etherlink.com, and set these for `registry-api` in `docker-compose.yml`:

```yaml
DCAP__PrivateKey: ${DCAP_PRIVATE_KEY}        # from a .env file that Git ignores
DCAP__BlockchainUrl: https://node.shadownet.etherlink.com
DCAP__BlockchainId: 127823
```

Then start LogSeal with `CHAIN_RPC=https://node.shadownet.etherlink.com EXPLORER_URL=https://shadownet.explorer.etherlink.com npm start`.

</details>

## Limits of this proof of concept

- **LogSeal detects changes after a batch is sealed.** New lines are protected once their batch is sealed: after 8 lines or 30 seconds, whichever comes first.
- **Stopping the sealer shows as a gap, but a running sealer cannot prove the logger saw every event.** If the logging source drops events while LogSeal keeps sealing heartbeats, nothing looks wrong. The gap check also needs `eth_getLogs` on the chain's RPC endpoint; without it, LogSeal falls back to the times written in its own records.
- **The chain holds checksums, not logs.** Verification compares the Registry's stored batch record with the checksum read from the TAR contract, and each log line with its fingerprint in that record. The logs and records stay off-chain.
- **A deleted line can be shown as sealed and missing, not recovered.** Its content is gone; the verifier reports its sequence number and sealed fingerprint.
- **The demo chain is local**, so the proofs here are a demonstration. For outside parties to verify independently, run the Registry on a public network (see the testnet section) and share the TAR id with them.
- The demo traffic is simulated. Real SSH logins can be read with `LOG_SOURCE` (see above); other log formats need their own parser.
- The dashboard has no login. It listens on localhost only by default, and the demo controls can be switched off with `DEMO_CONTROLS=false`.
- One log stream and one detection rule (brute-force logins).
- Rewriting the Registry's stored records needs file access to the Registry's data folder, which the local stack provides.

## Project layout

<details>
<summary><b>Source files</b></summary>

```
src/
  server.ts      HTTP API and static dashboard
  sealer.ts      TAR profile, batching, sealing as TAR versions
  verifier.ts    on-chain verification and auditor proofs
  chain.ts       direct reads from TAR smart contracts
  registry.ts    Registry API client with a single write queue
  bcbcti.ts      TAXII 2.1 client and STIX object verification
  alerts.ts      brute-force detection and evidence-backed alerts
  evidence.ts    incident evidence packages: capture and chain-only check
  logstore.ts    append-only JSON lines log with salted entries
  simulate.ts    simulated traffic, attack and tampering
  ingest.ts      real SSH logins from a log file or the systemd journal
  events.ts      one entry point for new events: log, detect, seal
  monitor.ts     automatic re-checks against the chain
  notify.ts      webhook notifications
  audit.ts       audit report (HTML and JSON)
  normalize.ts   SIEM input layer: maps Sentinel, Splunk and Elastic events to log lines
  sources.ts     log sources: status and last event of each source
  cli/verify.ts        command-line verifier
  cli/verify-proof.ts     checks a single-line proof file against the chain
  cli/verify-evidence.ts  checks an incident evidence package against the chain
test/            integration tests against the Registry API and chain
public/          dashboard (plain HTML, CSS and JavaScript)
docker-compose.yml
```

</details>

## Team

Snack Overflow: Rizonë Hyseni and Siona Mustafa.

## License

MIT
