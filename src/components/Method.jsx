export default function Method() {
  return (
    <section className="card method">
      <h2>Method</h2>
      <div className="method-grid">
        <div>
          <h3>Severity</h3>
          <p>CVSS v3.x: Low 0.1–3.9, Medium 4.0–6.9, High 7.0–8.9, Critical 9.0–10.0.</p>
        </div>
        <div>
          <h3>Priority score</h3>
          <p>
            <code>CVSS × criticality × exposure × exploit</code>. Criticality is 0.8, 1.0 or 1.2. Exposure is 1.0 (internal) or 1.25
            (internet-facing). Exploit is 1.2 when a public exploit exists.
          </p>
        </div>
        <div>
          <h3>Tiers</h3>
          <p>
            P1 fix first (12 or more), P2 fix soon (8 to 11.9), P3 planned (4 to 7.9), P4 backlog (under 4). False positives are
            excluded from ranking.
          </p>
        </div>
      </div>
      <p className="muted small">
        Scores assigned by the Nikto parser are heuristic starting values. Confirm the real CVSS on NVD, verify with Nmap NSE, and
        check searchsploit before reporting. The multipliers are a teaching heuristic, not a standard.
      </p>
    </section>
  );
}
