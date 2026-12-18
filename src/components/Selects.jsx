export function CritSelect({ value, onChange }) {
  return (
    <label>
      Asset criticality
      <select value={value} onChange={(e) => onChange(e.target.value)}>
        <option value="0.8">Low</option>
        <option value="1">Medium</option>
        <option value="1.2">High</option>
      </select>
    </label>
  );
}

export function ExpoSelect({ value, onChange }) {
  return (
    <label>
      Exposure
      <select value={value} onChange={(e) => onChange(e.target.value)}>
        <option value="1">Internal</option>
        <option value="1.25">Internet-facing</option>
      </select>
    </label>
  );
}
