import { useState } from "react";
import { NIKTO_EXAMPLE } from "../data.js";
import { parseNikto, exists } from "../logic.js";
import { CritSelect, ExpoSelect } from "./Selects.jsx";

export default function NiktoImport({ items, setItems, host, setHost, notify }) {
  const [text, setText] = useState("");
  const [crit, setCrit] = useState("1");
  const [expo, setExpo] = useState("1.25");

  const parse = () => {
    const h = host.trim();
    if (!h) return notify("Enter the target host first.", "err");
    const r = parseNikto(text, { host: h, crit: parseFloat(crit), expo: parseFloat(expo) });
    if (r.nohost && !r.list.length)
      return notify("Nikto reported 0 hosts tested. That means no web server was found. Check the IP, the port, and that the server is running.", "err");
    if (!r.list.length) return notify("No lines starting with “+” found. Paste the Nikto output.", "err");
    const fresh = [];
    r.list.forEach((v) => {
      if (!exists(items, v) && !exists(fresh, v)) fresh.push(v);
    });
    setItems([...items, ...fresh]);
    const dup = r.list.length - fresh.length;
    notify(`${fresh.length} finding(s) added${dup ? `, ${dup} duplicate(s) skipped` : ""}. Parsed scores are starting values: verify them.`);
  };

  return (
    <div>
      <p className="note">Only scan systems you own or have written permission to test.</p>
      <div className="grid">
        <label>
          Target host
          <input value={host} onChange={(e) => setHost(e.target.value)} placeholder="192.168.1.10" maxLength={60} />
        </label>
        <CritSelect value={crit} onChange={setCrit} />
        <ExpoSelect value={expo} onChange={setExpo} />
      </div>
      <label className="block">
        Paste lines starting with “+” from your Nikto scan
        <textarea
          className="mono"
          value={text}
          onChange={(e) => setText(e.target.value)}
          placeholder={"+ Server: Apache/2.4.29\n+ Allowed HTTP Methods: GET, POST, HEAD, OPTIONS, TRACE\n+ /server-status page is accessible"}
        />
      </label>
      <div className="row">
        <button className="btn pri" type="button" onClick={parse}>Parse and add</button>
        <button
          className="btn"
          type="button"
          onClick={() => {
            setText(NIKTO_EXAMPLE);
            if (!host) setHost("192.168.1.10");
          }}
        >
          Fill example scan
        </button>
      </div>
    </div>
  );
}
