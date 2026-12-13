# LogSeal demo video: script (2:00)

About 255 words of voice-over, roughly 125 words a minute: brisk but clear. If it feels rushed, trim scene 2 and scene 8 first. Read it aloud once while clicking through, and trim the voice-over, not the clicks, if it runs long. Builds on Siona's first draft (`LogSeal_demo_voiceover.md`).

## Before recording

- Screen 1920×1080, browser zoom 100%, one window: the dashboard at http://127.0.0.1:3000. Hide bookmarks and other tabs.
- Docker stack running, all three dots in the header green. Start LogSeal with `npm start` (demo buttons visible).
- Press **Reset**, then **Start traffic**, and wait about 40 seconds before recording, so the chart, the log and Top sources are already filled.
- Have a terminal ready next to the browser with the curl command from scene 7 typed in, not yet run.
- Have a downloaded proof file ready on the desktop (click any sealed log line, then **Download proof file**), for scene 6.
- Optional: put `docs/brand/video-title-card.png` (2 s) at the start and `docs/brand/video-end-card.png` (3 s) at the end when editing.

## Script

| Time | On screen | Voice-over |
|---|---|---|
| **0:00–0:10** | Title card, then the dashboard with live traffic. | When attackers break in, they edit the security logs to hide what they did. Those logs sit on servers the attacker controls. LogSeal makes that tampering impossible to hide. |
| **0:10–0:25** | Point at the chart, the green seals under it and the **Verified** strip. | Every few seconds LogSeal seals a batch of log lines through the Compellio Registry API, as a new version of one Tokenised Asset Record. The checksums live on the blockchain, where nobody can change them, and LogSeal checks the logs against them every fifteen seconds. |
| **0:25–0:45** | Click **Simulate attack**. The red bar rises, the attacker climbs to the top of **Top sources**, the alert appears and turns **Critical**. | Now an attacker guesses the admin password. After five failures LogSeal raises an alert and shares it with partners as a STIX indicator through Compellio's BCBCTI. The attacker gets in and exports customer data, so the alert turns critical. |
| **0:45–1:00** | Click **Investigate**. Scroll the timeline slowly. | The incident timeline puts the attack in order: the failed logins, the login, the export, the new owner account. Every event shows the sealed batch that protects it. |
| **1:00–1:20** | Close the panel. Click **Edit the log file**. Keep talking; within 15 seconds the red message appears and **tampered** turns red. Click the message, then a finding. | Later the attacker comes back and edits the log: the login now shows an internal address, and the new account is deleted. Nobody clicks anything. Within seconds LogSeal's automatic check finds it and names the exact lines that were changed and deleted. |
| **1:20–1:35** | Click **Check a proof file**, drop the proof file in. Green verdict. | An auditor does not have to trust us. This page checks a single line against the blockchain alone, without LogSeal, and without revealing any other line. |
| **1:35–1:48** | Switch to the terminal and run the curl command. Back in the dashboard, the new line appears with "via sentinel" and gets sealed. | LogSeal sits next to the tools a company already has. Events from Microsoft Sentinel, Splunk or Elastic are sealed the same way. |
| **1:48–2:00** | Click **Audit report**, scroll once. End card. | And for compliance under NIS2, one click produces an audit report of every batch, checked against the chain. LogSeal: security logs you can prove. |

## Scene 7 command

```bash
curl -X POST "http://127.0.0.1:3000/api/ingest?source=sentinel" \
  -H "Content-Type: application/json" \
  -d '{"event_type":"failed_login","username":"admin","source_ip":"192.168.1.50","timestamp":"'"$(date -u +%Y-%m-%dT%H:%M:%SZ)"'"}'
```

The timestamp is the current time, so the event is not marked late.

## If something goes wrong while recording

- **The alert does not turn Critical:** wait a few seconds; the escalation follows the successful login, which comes right after the failures.
- **The tampering is not caught within 15 seconds:** the automatic check runs every 15 seconds; keep talking, or press **Verify against blockchain**, which shows the result at once.
- **A red dot in the header:** a service is down. Run `docker compose ps`, then `docker compose up -d`, restart LogSeal, press Reset and start again.
- **Running long:** shorten scene 2's voice-over first, then drop scene 8 to one sentence. Keep scenes 3 to 5: the attack, the incident and the tampering being caught are the core of the video.

## Optional, if there is time: the live version

For a more convincing scene 3, run LogSeal with `LOG_SOURCE=journald` and attack it from a second laptop on the same network with `ssh admin@<laptop-ip>` and six wrong passwords. The alert then names that laptop's real address. This takes a second person and some rehearsal; the scripted version above is enough for the judges.
