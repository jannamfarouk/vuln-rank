import { useState } from "react";
import { STEPS } from "../data.js";

export default function Header({ theme, onToggleTheme, targetHost, onGoto }) {
  const [step, setStep] = useState("Prioritize");
  const info = STEPS[step];

  const pick = (name) => {
    setStep(name);
    if (name === "Scan") onGoto("import");
    if (name === "Prioritize") onGoto("findings");
  };

  return (
    <header className="hero">
      <div className="hero-top">
        <div className="brand">
          <span className="logo" aria-hidden="true">
            <svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <path d="M12 3l8 3v6c0 4.5-3.2 8.2-8 9-4.8-.8-8-4.5-8-9V6l8-3z" />
              <path d="M9 12l2 2 4-4" />
            </svg>
          </span>
          <div>
            <h1>VulnRank</h1>
            <p>Import scan output, verify findings, rank what to fix first.</p>
          </div>
        </div>
        <div className="hero-actions">
          <button className="btn ghost" type="button" onClick={() => onGoto("library")}>
            Browse famous vulnerabilities
          </button>
          <button className="btn icon" type="button" onClick={onToggleTheme} aria-label="Toggle light and dark theme" title="Toggle theme">
            {theme === "dark" ? "☀" : "☾"}
          </button>
        </div>
      </div>

      <ol className="pipeline" aria-label="Assessment workflow">
        {Object.keys(STEPS).map((name, i) => (
          <li key={name}>
            <button type="button" className={"step" + (step === name ? " on" : "")} onClick={() => pick(name)}>
              <span className="step-n">{i + 1}</span>
              {name}
            </button>
          </li>
        ))}
      </ol>

      <div className="stepinfo" aria-live="polite">
        <div>{info[0]}</div>
        {info[1] && <pre>{info[1].replace(/TARGET/g, targetHost.trim() || "TARGET")}</pre>}
      </div>
    </header>
  );
}
