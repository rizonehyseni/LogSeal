import { chainId, explorerAddressUrl } from "./chain.js";
import { config } from "./config.js";
import { issuesOf } from "./monitor.js";
import { state } from "./state.js";
import type { VerifyReport } from "./verifier.js";

// Audit report: the result of one verification, per batch, in a form an
// auditor can file. JSON for tools, HTML for people (print it to PDF).

export interface AuditReport {
  format: "logseal-audit-report/v1";
  generatedAt: string;
  stream: string;
  streamTarId: string | null;
  profileTarId: string | null;
  chainId: number | null;
  registryUrl: string;
  explorerUrl: string | null;
  summary: {
    result: "verified" | "findings" | "nothing-sealed";
    batchesSealed: number;
    verified: number;
    tampered: number;
    missingPeriods: number;
    linesChecked: number;
    awaitingSeal: number;
    onChainVersions: number;
  };
  batches: {
    tarVersion: number;
    lines: string;
    sealedAt: string | null;
    onChainChecksum: string;
    storedRecordMatchesChain: boolean;
    chainLinkOk: boolean;
    status: "verified" | "lines changed" | "record rewritten";
    changes: string[];
  }[];
  missingPeriods: { from: string; to: string | null; seconds: number; afterVersion: number }[];
  findings: string[];
  alerts: { id: string; ip: string; raisedAt: string; status: string; bcbctiTarId: string | null; evidenceLines: number[] }[];
}

export async function buildAudit(report: VerifyReport): Promise<AuditReport> {
  const lineBatches = report.batches.filter((b) => !b.heartbeat);
  const findings = issuesOf(report).map((i) => i.text);
  const verified = lineBatches.filter((b) => b.status === "intact").length;
  return {
    format: "logseal-audit-report/v1",
    generatedAt: report.checkedAt,
    stream: config.streamName,
    streamTarId: report.streamTarId,
    profileTarId: state.profileTarId,
    chainId: await chainId(),
    registryUrl: config.registryUrl,
    explorerUrl: report.streamTarId ? explorerAddressUrl(report.streamTarId) : null,
    summary: {
      result: !lineBatches.length ? "nothing-sealed" : findings.length ? "findings" : "verified",
      batchesSealed: lineBatches.length,
      verified,
      tampered: lineBatches.length - verified,
      missingPeriods: report.gaps.length,
      linesChecked: lineBatches.reduce((n, b) => n + b.lines.filter((l) => l.status !== "inserted").length, 0),
      awaitingSeal: report.unsealedLines,
      onChainVersions: report.onChainVersions,
    },
    batches: lineBatches.map((b) => ({
      tarVersion: b.version,
      lines: b.firstSeq === b.lastSeq ? `${b.firstSeq}` : `${b.firstSeq}–${b.lastSeq}`,
      sealedAt: b.sealedAt,
      onChainChecksum: b.chainChecksum,
      storedRecordMatchesChain: b.registryMatchesChain,
      chainLinkOk: b.chainLinkOk,
      status: b.status === "intact" ? "verified" : b.status === "tampered" ? "lines changed" : "record rewritten",
      changes: [
        ...b.lines.filter((l) => l.status !== "intact").map((l) => `line ${l.seq} ${l.status}`),
        ...b.unreadable.map((u) => `damaged line at file line ${u.position}`),
        ...(b.chainLinkOk ? [] : ["chain link to the previous batch broken"]),
        ...(b.status === "record-altered" ? ["stored record no longer matches the on-chain checksum"] : []),
      ],
    })),
    missingPeriods: report.gaps.map((g) => ({ from: g.from, to: g.to, seconds: g.seconds, afterVersion: g.afterVersion })),
    findings,
    alerts: state.alerts.map((a) => ({
      id: a.id,
      ip: a.ip,
      raisedAt: a.createdAt,
      status: a.status,
      bcbctiTarId: a.tarId ?? null,
      evidenceLines: a.evidence.map((e) => e.seq),
    })),
  };
}

const esc = (v: unknown) =>
  String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
const when = (iso: string | null) => (iso ? new Date(iso).toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC") : "–");

export function auditHtml(a: AuditReport): string {
  const s = a.summary;
  const verdict =
    s.result === "verified"
      ? `All ${s.linesChecked} sealed lines in ${s.batchesSealed} batches match their checksums on the chain.`
      : s.result === "findings"
        ? `${a.findings.length} finding${a.findings.length === 1 ? "" : "s"}: the log or its stored records no longer match the chain.`
        : "Nothing has been sealed yet.";
  const row = (k: string, v: string) => `<tr><th>${k}</th><td>${v}</td></tr>`;
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>LogSeal audit report</title>
<style>
  body { font: 13px/1.5 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; color: #111; background: #fff; margin: 0; padding: 32px; }
  main { max-width: 980px; margin: 0 auto; }
  h1 { font-size: 22px; margin: 0 0 4px; } h2 { font-size: 15px; margin: 24px 0 8px; }
  .muted { color: #555; } .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; word-break: break-all; }
  table { width: 100%; border-collapse: collapse; margin-top: 6px; }
  th, td { text-align: left; vertical-align: top; padding: 5px 8px; border-bottom: 1px solid #e3e3e3; }
  .meta th { width: 190px; color: #555; font-weight: 500; }
  .batches th { background: #f5f5f5; font-weight: 600; }
  .verdict { padding: 10px 14px; border-radius: 6px; border: 1px solid; margin: 14px 0; font-weight: 600; }
  .verdict.ok { border-color: #2f9e44; background: #ebfbee; } .verdict.bad { border-color: #e03131; background: #fff5f5; } .verdict.none { border-color: #ccc; }
  .ok { color: #2b8a3e; } .bad { color: #c92a2a; } .nowrap { white-space: nowrap; }
  .toolbar { display: flex; gap: 10px; margin-bottom: 18px; }
  .toolbar button, .toolbar a { font: inherit; padding: 6px 12px; border: 1px solid #bbb; border-radius: 6px; background: #fff; color: #111; text-decoration: none; cursor: pointer; }
  @media print { .toolbar { display: none; } body { padding: 0; } }
</style></head>
<body><main>
  <div class="toolbar"><button onclick="window.print()">Print or save as PDF</button><a href="?format=json" download="logseal-audit-report.json">Download JSON</a></div>
  <h1>LogSeal audit report</h1>
  <div class="muted">Log stream ${esc(a.stream)}, checked ${esc(when(a.generatedAt))}</div>
  <div class="verdict ${s.result === "verified" ? "ok" : s.result === "findings" ? "bad" : "none"}">${esc(verdict)}</div>

  <table class="meta">
    ${row("Log stream TAR", `<span class="mono">${esc(a.streamTarId ?? "–")}</span>${a.explorerUrl ? ` <a href="${esc(a.explorerUrl)}">contract</a>` : ""}`)}
    ${row("TAR profile", `<span class="mono">${esc(a.profileTarId ?? "–")}</span>`)}
    ${row("Chain", `eip155:${esc(a.chainId ?? "?")}`)}
    ${row("Batches sealed", `${s.batchesSealed} (${s.verified} verified, <span class="${s.tampered ? "bad" : ""}">${s.tampered} tampered</span>)`)}
    ${row("Lines checked", String(s.linesChecked))}
    ${row("Missing periods", `<span class="${s.missingPeriods ? "bad" : ""}">${s.missingPeriods}</span>`)}
    ${row("Lines awaiting seal", String(s.awaitingSeal))}
    ${row("On-chain versions read", `${s.onChainVersions} (including empty heartbeat seals)`)}
  </table>

  <h2>Batches</h2>
  <table class="batches">
    <tr><th>TAR version</th><th>Lines</th><th>Sealed at</th><th>On-chain checksum</th><th>Stored record</th><th>Chain link</th><th>Result</th></tr>
    ${a.batches
      .map(
        (b) => `<tr><td>v${b.tarVersion}</td><td class="nowrap">${esc(b.lines)}</td><td>${esc(when(b.sealedAt))}</td>
      <td class="mono">${esc(b.onChainChecksum)}</td>
      <td class="${b.storedRecordMatchesChain ? "ok" : "bad"}">${b.storedRecordMatchesChain ? "matches" : "differs"}</td>
      <td class="${b.chainLinkOk ? "ok" : "bad"}">${b.chainLinkOk ? "ok" : "broken"}</td>
      <td class="${b.status === "verified" ? "ok" : "bad"}">${esc(b.status)}${b.changes.length ? `<br><span class="muted">${esc(b.changes.join("; "))}</span>` : ""}</td></tr>`,
      )
      .join("")}
  </table>

  <h2>Missing periods</h2>
  ${a.missingPeriods.length ? `<table>${a.missingPeriods.map((g) => `<tr><td>No seal from ${esc(when(g.from))} to ${esc(g.to ? when(g.to) : "now")} (${g.seconds} s), after batch v${g.afterVersion}</td></tr>`).join("")}</table>` : `<p class="muted">None. Sealing ran without interruption, measured with the block timestamps of the anchors.</p>`}

  <h2>Threat alerts shared through BCBCTI</h2>
  ${a.alerts.length ? `<table>${a.alerts.map((al) => `<tr><td>${esc(when(al.raisedAt))}</td><td class="mono nowrap">${esc(al.ip)}</td><td>${esc(al.status)}${al.bcbctiTarId ? ` as <span class="mono">${esc(al.bcbctiTarId)}</span>` : ""}</td><td>evidence lines ${esc(al.evidenceLines.join(", "))}</td></tr>`).join("")}</table>` : `<p class="muted">None.</p>`}

  <h2>Method</h2>
  <p>Each batch is a version of the log stream TAR in the Compellio Registry. Its checksum, SHA-256 over the JCS (RFC 8785) form of the batch record, was read
  directly from the TAR smart contract with <span class="mono">getChecksum(version)</span>, not from the Registry or LogSeal. Every log line was fingerprinted
  with a salt before sealing; a line that is changed, deleted, inserted or moved no longer matches its batch. A missing period is a gap between two anchors
  longer than twice the seal interval plus a grace period, measured with block timestamps. Anyone with access to the chain can repeat this check with
  <span class="mono">npm run verify</span>, or check a single line with a proof file.</p>
  <p class="muted">Generated by LogSeal. Registry ${esc(a.registryUrl)}.</p>
</main></body></html>`;
}
