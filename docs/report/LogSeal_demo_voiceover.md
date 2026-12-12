# LogSeal demo voice-over (2 minutes)

Target: 224 words at about 112 words/minute. Use the eight screen actions as timing anchors. The script is a pace estimate; a team member should read it aloud once and trim to the captured clicks.

**0:00–0:12 — 1. Show the dashboard and service status**
This is LogSeal. It protects security logs against quiet changes by someone who can edit the server’s files. The demo uses Compellio’s Registry API and a local blockchain.

**0:12–0:26 — 2. Start the log stream**
I’ll start the traffic. LogSeal records each event locally, fingerprints each line, and seals a batch as a version of one Tokenised Asset Record. Small batches are sealed on a timer too.

**0:26–0:41 — 3. Simulate a real attack pattern**
Now I’ll simulate repeated failed administrator logins, followed by a successful login and a data export. The detector groups the failed attempts from one address into an alert.

**0:41–0:56 — 4. Show the BCBCTI alert**
The alert is a STIX indicator sent through BCBCTI. Its evidence points to the precise sealed log lines. The alert and the batch are registered through the Compellio tools.

**0:56–1:10 — 5. Verify as a partner**
A partner can check the alert record and its linked evidence. The partner sees only the relevant lines, not the company’s complete log.

**1:10–1:24 — 6. Open a line proof**
This proof contains one line and the sealed batch record. The rest of the batch is represented by salted fingerprints, so unrelated log content stays private.

**1:24–1:40 — 7. Edit the stored log**
Now the attacker edits a successful login and removes the backdoor account event. The local file has changed, but the blockchain checksum has not.

**1:40–2:00 — 8. Verify and show the result**
LogSeal compares the records with checksums read directly from the TAR contracts. It identifies the changed and deleted lines. An auditor can also check a downloaded proof in the standalone verifier. This proof shows integrity after sealing; the pilot must also validate log collection and retention.
