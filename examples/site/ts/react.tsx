// The site's React components, used from Rust with `#[react]`.
import { useState, type ReactNode } from "react";

export function Stars(props: { value: number; max: number; onRate: (n: number) => void }) {
  const [hover, setHover] = useState(0);
  const shown = hover || props.value;
  return (
    <div className="stars" onMouseLeave={() => setHover(0)}>
      {Array.from({ length: props.max }, (_, i) => i + 1).map((n) => (
        <button
          key={n}
          type="button"
          aria-label={`${n} of ${props.max}`}
          aria-pressed={n === props.value}
          className={n <= shown ? "lit" : ""}
          onMouseEnter={() => setHover(n)}
          onClick={() => props.onRate(n)}
        >
          ★
        </button>
      ))}
    </div>
  );
}

// A React app around a picker that doxa renders into `children`.
export function Host(props: { picked: string; onFilter: (text: string) => void; children: ReactNode }) {
  const [filter, setFilter] = useState("");
  return (
    <div className="nest react">
      <p className="which">
        <b>Your React app</b>
        <code>{"<WidgetPicker contains={filter} onOpen={setOpen} />"}</code>
      </p>
      <label>
        Filter
        <input
          value={filter}
          placeholder="Try ge"
          autoComplete="off"
          onChange={(e) => {
            setFilter(e.target.value);
            props.onFilter(e.target.value);
          }}
        />
      </label>
      {props.children}
      <p className="says">
        {props.picked ? `${props.picked}, picked in Rust and shown by React` : "Pick a widget, or click the count."}
      </p>
    </div>
  );
}

export function Count(props: { total: number; onPick: (times: number) => void }) {
  const [times, setTimes] = useState(0);
  const pick = () => {
    setTimes(times + 1);
    props.onPick(times + 1);
  };
  return (
    <button type="button" className="count" onClick={pick}>
      {`${props.total} widget${props.total === 1 ? "" : "s"}, clicked ${times}×`}
    </button>
  );
}
