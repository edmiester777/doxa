// Everything the site draws on a canvas, bound from Rust with `#[npm]`. Rust owns the state and
// calls `draw` when it changes; this file owns time, size and colour.

const FONT = '"JetBrains Mono", monospace';
const CODE =
  '#[patch("/api/widgets/{name}")] pub async fn rename_widget( widget: Grant<Widget>, State(catalog): State<Catalog>, Valid(Json(rename)): Valid<Json<Rename>>, ) -> Result<Json<Widget>, WidgetError> { catalog.rename(widget.id, &rename.name).map(Json) }  ';
const PALETTES = {
  dusk: [[255, 193, 77], [255, 92, 138], [138, 61, 255]],
  ice: [[205, 244, 255], [84, 178, 255], [92, 74, 255]],
  acid: [[236, 255, 110], [70, 226, 130], [0, 128, 170]],
  ember: [[255, 214, 120], [255, 96, 40], [150, 20, 40]],
};
// The logo's slats, as fractions of the sun's height.
const SLATS = [[0.54, 0.57], [0.65, 0.695], [0.76, 0.82], [0.88, 0.94]];

// Where the layout stacks, as in site.css.
const stacked = matchMedia("(max-width: 940px)");
const still = matchMedia("(prefers-reduced-motion: reduce)");
const clock = () => performance.now() / 1000;
const lerp = (a, b, t) => a + (b - a) * t;
const rgb = (c) => `rgb(${c.join()})`;
const mix = (a, b, t) => rgb(a.map((v, i) => Math.round(lerp(v, b[i], t))));
const ramp = (p, v) => (v < 0.5 ? mix(p[0], p[1], v * 2) : mix(p[1], p[2], v * 2 - 1));
const clamp = (v) => Math.max(0, Math.min(1, v));

let shade = { at: -1, dark: true };
// Whether the page is dark, read from its own ink.
function dark() {
  if (clock() - shade.at > 0.25) {
    const ink = getComputedStyle(document.body).color.match(/[\d.]+/g) || [255];
    shade = { at: clock(), dark: Number(ink[0]) > 127 };
  }
  return shade.dark;
}

function point([a, b, c, d], t) {
  const u = 1 - t;
  return [0, 1].map(
    (i) => u * u * u * a[i] + 3 * u * u * t * b[i] + 3 * u * t * t * c[i] + t * t * t * d[i],
  );
}

// ---- the sun

function sun(c, x, y, R, cw, ch, t, how = {}) {
  const { word = "doxa", speed = 3, palette = "dusk", flat, torn = 0 } = how;
  const letters = [...(word || "doxa")];
  const n = letters.length;
  const colours = PALETTES[palette] || PALETTES.dusk;
  const wide = Math.floor(R / cw);
  const tall = Math.floor(R / ch);
  c.font = `700 ${ch * 1.04}px ${FONT}`;
  for (let r = -tall; r <= tall; r++) {
    const v = (r * ch + R) / (2 * R);
    if (SLATS.some((s) => v > s[0] - 0.004 && v < s[1] + 0.008)) continue;
    c.fillStyle = flat || ramp(colours, clamp(v));
    const half = Math.sqrt(Math.max(0, R * R - (r * ch) ** 2));
    const beat = Math.floor(t * 9);
    const slip = torn && Math.sin(beat * 7.3 + r * 3.1) > 0.45 ? Math.sin(r * 9 + beat) * cw * 3.5 * torn : 0;
    for (let k = -wide; k <= wide; k++) {
      if (Math.abs(k * cw) > half) continue;
      const wave =
        Math.sin(k * 0.38 + r * 0.55 - t * speed * 0.7) * Math.sin(k * 0.13 - r * 0.21 + t * speed * 0.37);
      c.globalAlpha = 0.62 + 0.38 * Math.max(0, 0.62 + 0.38 * wave);
      const at = (((k + r - Math.floor(t * speed)) % n) + n) % n;
      c.fillText(letters[at], x + k * cw + slip, y + r * ch);
    }
  }
  c.globalAlpha = 1;
}

function stars(c, w, floor, count, t, dim, hidden) {
  c.fillStyle = dark() ? "#b08cff" : "#6a2be0";
  for (let i = 0; i < count; i++) {
    const x = (i * 137.5) % w;
    const y = (i * 89.3) % floor;
    if (hidden(x, y)) continue;
    c.globalAlpha = dim[0] + dim[1] * Math.abs(Math.sin(t * 0.7 + i));
    c.fillText("·+"[i % 2], x, y);
  }
}

const glyph = (k, r, t) =>
  CODE[(k + r * 37 + Math.floor(t * 1.2) * (r % 2 ? 1 : -1) + CODE.length * 99) % CODE.length];

// ---- the home page's sky

// Where each sun goes, inside the page's column.
function places(w, h, scene) {
  const n = scene.suns.length;
  const phone = stacked.matches;
  const pad = Math.max(0, (w - 1128) / 2);
  const inner = w - pad * 2;
  const sea = scene.waves != null;
  const horizon = h - (phone ? 130 : Math.min(212, h * 0.3));
  const R = (phone ? 86 : Math.min(212, h * 0.33)) / (n > 1 ? Math.min(2.4, 1 + 0.3 * n) : 1);
  return scene.suns.map((s, i) => {
    const spread = n > 1 ? i / (n - 1) : 0;
    const across = phone ? (n > 1 ? 0.18 + 0.64 * spread : 0.5) : n > 1 ? 0.62 + 0.3 * spread : 0.74;
    return { x: pad + inner * across, y: horizon - R * (sea ? (phone ? 0.62 : 0.46) : 0.7), R, ...s };
  });
}

function sky(o, c, w, h, t) {
  const { scene } = o;
  const phone = stacked.matches;
  const cw = phone ? 7.2 : 8.6;
  const ch = phone ? 11 : 13;
  const sea = scene.waves != null;
  const horizon = Math.floor((h - (phone ? 130 : Math.min(212, h * 0.3))) / ch) * ch;
  const suns = places(w, h, scene);
  const pad = Math.max(0, (w - 1128) / 2);
  const readable = pad + 600;
  zones(o, suns, sea);

  c.font = `400 ${ch}px ${FONT}`;
  stars(c, w, sea ? horizon - 30 : h, phone ? 40 : Math.round(w / 9.5), t, [0.12, 0.3], (x, y) =>
    suns.some((s) => Math.hypot(x - s.x, y - s.y) < s.R + 12),
  );
  c.save();
  c.beginPath();
  c.rect(0, 0, w, sea ? horizon - ch / 2 : h);
  c.clip();
  suns.forEach((s) => sun(c, s.x, s.y, s.R, phone ? 7 : 9, phone ? 9.5 : 12, t, s));
  c.restore();
  if (!sea) return;

  const swell = scene.waves / 3;
  const colours = PALETTES[suns[0]?.palette] || PALETTES.dusk;
  o.ripples = o.ripples.filter((r) => t - r.t < 4);
  const beam = (t - o.sent) / 1.5;
  c.font = `600 ${ch * 0.95}px ${FONT}`;
  for (let r = 0; horizon + r * ch < h + ch; r++) {
    const y = horizon + r * ch;
    const d = (y - horizon) / (h - horizon);
    const step = lerp(0.55, 0.13, d);
    for (let k = 0; k * cw < w; k++) {
      const x = k * cw + cw / 2;
      let v =
        (Math.sin(k * step + t * 1.5 * swell + r * 0.9) + Math.sin(k * step * 0.43 - t * 0.9 * swell + r * 1.7)) *
        0.5 *
        Math.min(2, swell);
      for (const q of o.ripples) {
        const age = t - q.t;
        const edge = Math.hypot(x - q.x, (y - q.y) * 2.1) - age * 190;
        if (Math.abs(edge) < 46) v += Math.cos(edge * 0.11) * 1.5 * (1 - age / 4);
      }
      const glare = suns.some((s) => Math.abs(x - s.x) < s.R * (0.94 - d * 0.35) + Math.sin(r * 1.3 + t * 2) * 16);
      const lit = glare && (r % 3 !== 2 || v > 0.1);
      let alpha = 0.16 + 0.42 * Math.max(0, v) * (0.45 + d * 0.55);
      let colour = dark() ? "#8a7fc0" : "#7468a8";
      if (lit) {
        colour = ramp(colours, Math.min(1, 0.28 + d * 0.72));
        alpha = 0.35 + 0.6 * Math.max(0, v + 0.3);
      }
      if (beam > 0 && beam < 1.15 && Math.abs(d - beam) < 0.13) {
        if (suns.some((s) => Math.abs(x - s.x) < 16 + d * 46)) {
          colour = dark() ? "#ffffff" : "#14121f";
          alpha = 1;
        }
      }
      // Keep the sea quiet behind the words.
      if (!phone && x < readable && d < 0.62) alpha *= 0.45;
      if (alpha < (phone || x > readable ? 0.17 : 0.09)) continue;
      c.globalAlpha = Math.min(1, alpha);
      c.fillStyle = colour;
      c.fillText(glyph(k, r, t), x, y + Math.sin(k * step + t * 1.5 * swell + r) * 2 * swell);
    }
  }
}

// Lay each sun's clickable element over it.
function zones(o, suns, sea) {
  const key = JSON.stringify([suns, sea]);
  if (key === o.zones) return;
  o.zones = key;
  o.box.querySelectorAll("[data-sun]").forEach((el, i) => {
    const s = suns[i];
    if (!s) return;
    Object.assign(el.style, {
      left: `${s.x - s.R}px`,
      top: `${s.y - s.R}px`,
      width: `${s.R * 2}px`,
      height: `${s.R * (sea ? 1.3 : 2)}px`,
    });
  });
}

function stir(o) {
  let last = 0;
  const at = (e) => {
    const r = o.canvas.getBoundingClientRect();
    o.ripples.push({ x: e.clientX - r.left, y: e.clientY - r.top, t: clock() });
    if (o.ripples.length > 7) o.ripples.shift();
  };
  o.box.addEventListener("pointermove", (e) => {
    if (clock() - last < 0.28) return;
    last = clock();
    at(e);
  });
  o.box.addEventListener("pointerdown", at);
}

// ---- the band above a page

function band(o, c, w, h, t) {
  const { phase } = o.scene;
  const phone = stacked.matches;
  const ch = phone ? 11 : 13;
  const cw = phone ? 7.2 : 8.6;
  const horizon = h - (phone ? 66 : 78);
  const pad = Math.max(0, (w - 1128) / 2);
  const R = phone ? 50 : Math.min(124, (h - 78) * 0.36);
  const x0 = pad + (w - pad * 2) * (phone ? 0.78 : 0.82);
  const y0 = horizon - R * (1.02 - phase * 1.45);
  c.font = `400 ${ch}px ${FONT}`;
  stars(c, w, horizon - 20, phone ? 24 : Math.round(w / 16), t, [0.1, 0.14 + phase * 0.3], (x, y) =>
    Math.hypot(x - x0, y - y0) < R + 12,
  );
  c.save();
  c.beginPath();
  c.rect(0, 0, w, horizon - 6);
  c.clip();
  sun(c, x0, y0, R, phone ? 6.4 : 7.6, phone ? 8.8 : 10.6, t);
  c.restore();
  c.font = `600 ${ch * 0.95}px ${FONT}`;
  for (let r = 0; horizon + r * ch < h; r++) {
    for (let k = 0; k * cw < w; k++) {
      const x = k * cw + 4;
      const d = (r * ch) / (h - horizon);
      const v = (Math.sin(k * 0.3 + t * 1.5 + r * 0.9) + Math.sin(k * 0.13 - t * 0.9 + r * 1.7)) * 0.5;
      const lit = Math.abs(x - x0) < R * (0.94 - d * 0.35) + Math.sin(r * 1.3 + t * 2) * 12;
      const alpha = lit ? 0.35 + 0.6 * Math.max(0, v + 0.3) : (0.12 + 0.4 * Math.max(0, v)) * (1 - d * 0.6);
      if (alpha < 0.1) continue;
      c.globalAlpha = Math.min(1, alpha) * (1 - d * 0.35);
      c.fillStyle = lit ? ramp(PALETTES.dusk, Math.min(1, 0.3 + d * 0.7)) : dark() ? "#8a7fc0" : "#7468a8";
      c.fillText(glyph(k, r, t), x, horizon + r * ch + 6);
    }
  }
}

// ---- wires

const COLOURS = () =>
  dark()
    ? { server: [108, 184, 247], page: [176, 140, 255], plain: [230, 225, 245], bad: [255, 92, 138], good: "#7ee2a8", ink: "#ffffff", paper: "#0b0912" }
    : { server: [18, 97, 166], page: [106, 43, 224], plain: [40, 36, 60], bad: [200, 30, 91], good: "#14703c", ink: "#14121f", paper: "#f7f5fd" };

function wire(c, P, colour, lit, head) {
  c.globalAlpha = lit ? 0.7 : 0.18;
  c.lineWidth = 1;
  c.strokeStyle = rgb(colour);
  c.beginPath();
  c.moveTo(...P[0]);
  c.bezierCurveTo(...P[1], ...P[2], ...P[3]);
  c.stroke();
  if (head == null) return;
  c.lineWidth = 2;
  for (let i = 0; i < 10; i++) {
    const u = head - i * 0.027;
    const v = u - 0.027;
    if (v < 0 || u > 1) continue;
    c.globalAlpha = 0.95 * (1 - i / 10);
    c.beginPath();
    c.moveTo(...point(P, v));
    c.lineTo(...point(P, u));
    c.stroke();
  }
}

// `el`'s box within the canvas.
function box(o, el) {
  const a = o.canvas.getBoundingClientRect();
  const b = el.getBoundingClientRect();
  return { x: b.left - a.left, y: b.top - a.top, w: b.width, h: b.height, mid: b.top - a.top + b.height / 2 };
}

function parcel(c, text, P, f, colour, paper) {
  if (f < 0 || f > 1) return;
  const [x, y] = point(P, f);
  c.globalAlpha = 1;
  c.font = `700 12px ${FONT}`;
  const w = c.measureText(text).width + 12;
  c.fillStyle = paper;
  c.fillRect(x - w / 2, y - 10, w, 20);
  c.strokeStyle = colour;
  c.lineWidth = 1;
  c.strokeRect(x - w / 2, y - 10, w, 20);
  c.fillStyle = colour;
  c.fillText(text, x, y + 0.5);
}

// The live route: every line of the source is wired to the part of the page it decides.
function lab(o, c, w, h, t) {
  const { scene } = o;
  const left = o.box.querySelector("[data-end=source]");
  const right = o.box.querySelector("[data-end=page]");
  const gap = o.box.querySelector("[data-end=gap]");
  if (!left || !right || !gap) return;
  const phone = stacked.matches;
  const [L, R, G] = [left, right, gap].map((el) => box(o, el));
  const r = phone ? 64 : Math.min(98, G.w / 2 - 34);
  const x = G.x + G.w / 2;
  const y = G.mid;
  const colours = COLOURS();
  const lines = [...left.querySelectorAll("[data-line]")];
  const ends = (el) => {
    const i = lines.indexOf(el) - (lines.length - 1) / 2;
    const to = right.querySelector(`[data-part="${el.dataset.to}"]`) || right;
    if (phone) {
      const a = [[x + i * 34, L.y + L.h], [x + i * 34, y - r - 8], [x + i * 9, y - r - 12], [x + i * 9, y - r + 14]];
      const b = [[x + i * 9, y + r - 14], [x + i * 9, y + r + 12], [x + i * 34, y + r + 8], [x + i * 34, R.y]];
      return [a, b];
    }
    const from = box(o, el).mid;
    const T = box(o, to);
    const into = T.y + Math.max(8, T.h / 2);
    return [
      [[L.x + L.w, from], [L.x + L.w + 48, from], [x - r - 30, y + i * 13], [x - r + 14, y + i * 13]],
      [[x + r - 14, y + i * 13], [x + r + 30, y + i * 13], [R.x - 48, into], [R.x, into]],
    ];
  };
  const request = scene.request;
  const A = request ? (clock() - o.started) / 2.1 : 9;
  const busy = A < 1;
  for (const el of lines) {
    const on = el.dataset.line === scene.hot && !busy;
    const [a, b] = ends(el);
    const f = still.matches ? 0.6 : (t * 0.45) % 1.3;
    wire(c, a, colours.server, on, on ? (f + 0.65) % 1.3 : null);
    wire(c, b, scene.broken && on ? colours.bad : colours.page, on, on ? f : null);
  }
  if (busy) {
    const at = lines.find((el) => el.dataset.line === request.line) || lines[0];
    const call = lines.find((el) => el.dataset.line === "call") || at;
    const [a] = ends(at);
    const [, b] = ends(call);
    const ink = request.status < 300 ? colours.good : rgb(colours.bad);
    if (A < 0.42) parcel(c, "PATCH", b, 1 - A / 0.3, colours.ink, colours.paper);
    if (A > 0.3 && A < 0.62) parcel(c, "PATCH", a, 1 - (A - 0.3) / 0.22, colours.ink, colours.paper);
    if (A > 0.6 && A < 0.84) parcel(c, String(request.status), a, (A - 0.6) / 0.18, ink, colours.paper);
    if (A > 0.76) parcel(c, String(request.status), b, (A - 0.76) / 0.2, ink, colours.paper);
  }
  const refused = busy && request.status >= 400 && A > 0.55;
  const torn = scene.broken ? 1 : refused ? 0.6 : 0;
  sun(c, x, y, r, phone ? 5.6 : 7.3, phone ? 7.6 : 10.2, t, { flat: torn ? rgb(colours.bad) : null, torn });
}

// A feature's diagram: lines of source on the left, what is read from them on the right.
function wires(o, c, w, h, t) {
  const { scene } = o;
  const source = o.box.querySelector("[data-end=source]");
  const gap = o.box.querySelector("[data-end=gap]");
  if (!source || !gap) return;
  const phone = stacked.matches;
  const S = box(o, source);
  const G = box(o, gap);
  const colours = COLOURS();
  const lines = [...source.querySelectorAll("[data-wire]")];
  const panes = [...o.box.querySelectorAll("[data-pane]")];
  const bad = panes.some((p) => p.dataset.bad === "true");
  const r = phone ? 50 : Math.min(68, G.w / 2 - 12);
  const x = G.x + G.w / 2;
  const mids = lines.map((l) => box(o, l).mid);
  const mean = mids.length ? mids.reduce((a, b) => a + b, 0) / mids.length : 120;
  const y = phone ? G.mid : Math.max(G.y + r + 28, Math.min(h - r - 22, mean));
  const A = still.matches ? 9 : (clock() - o.started) / 0.95;
  lines.forEach((el, i) => {
    const e = (i - (lines.length - 1) / 2) * 14;
    const P = phone
      ? [[x + e * 3, S.y + S.h], [x + e * 3, y - r], [x + e, y - r - 8], [x + e, y - r + 12]]
      : [[S.x + S.w, mids[i]], [S.x + S.w + 32, mids[i]], [x - r - 26, y + e], [x - r + 12, y + e]];
    const lit = el.dataset.lit === "true";
    wire(c, P, colours.server, lit, lit && scene.turn && A < 1.4 ? A * 2.2 : null);
  });
  panes.forEach((el, i) => {
    const b = box(o, el);
    const into = b.y + Math.min(17, b.h / 2);
    const e = (i - (panes.length - 1) / 2) * 14;
    const P = phone
      ? [[x + e, y + r - 12], [x + e, y + r + 8], [x + e * 3, y + r], [x + e * 3, box(o, panes[0]).y - 2]]
      : [[x + r - 12, y + e], [x + r + 26, y + e], [b.x - 32, into], [b.x, into]];
    const hit = el.dataset.hit === "true";
    const colour = el.dataset.bad === "true" ? colours.bad : scene.page ? colours.page : colours.plain;
    wire(c, P, colour, hit, hit && scene.turn && A > 0.42 && A < 1.4 ? (A - 0.42) * 2 : null);
  });
  c.globalAlpha = 1;
  sun(c, x, y, r, phone ? 5 : 5.8, phone ? 6.8 : 8.2, t, { flat: bad ? rgb(colours.bad) : null });
}

// ---- counting edits

// A stream: each event's line in the API is wired to the line of the page that handles it.
function stream(o, c) {
  const { scene } = o;
  const end = (name) => o.box.querySelector(`[data-end=${name}]`);
  if (!end("source") || !end("page")) return;
  const phone = stacked.matches;
  const S = box(o, end("source"));
  const R = box(o, end("page"));
  const colours = COLOURS();
  const lines = [...o.box.querySelectorAll("[data-from]")];
  lines.forEach((el, i) => {
    const name = el.dataset.from;
    const to = o.box.querySelector(`[data-to=${name}]`);
    if (!to) return;
    const x = S.x + S.w / 2 + (i - (lines.length - 1) / 2) * 34;
    const [a, b] = [box(o, el).mid, box(o, to).mid];
    const [down, up] = [S.y + S.h, R.y];
    const P = phone
      ? [[x, down], [x, down + 20], [x, up - 20], [x, up]]
      : [[S.x + S.w, a], [S.x + S.w + 40, a], [R.x - 40, b], [R.x, b]];
    const bad = scene.broken && name === "cite";
    const sent = scene.flying === name;
    wire(c, P, bad ? colours.bad : sent ? colours.page : colours.plain, bad || sent, null);
    if (!sent || still.matches) return;
    const f = ((clock() - o.started) * 1000) / (name === "token" ? 150 : 420);
    parcel(c, name, P, Math.min(1, f), rgb(colours.page), colours.paper);
  });
}

// One connection, split between the components on it.
function shared(o, c) {
  const { scene } = o;
  const [source, gap] = ["source", "gap"].map((n) => o.box.querySelector(`[data-end=${n}]`));
  if (!source || !gap) return;
  const phone = stacked.matches;
  const [S, G] = [box(o, source), box(o, gap)];
  const colours = COLOURS();
  const trunk = scene.down ? colours.bad : colours.server;
  const fork = phone ? [G.x + G.w / 2, G.mid] : [G.x + G.w * 0.45, S.mid];
  const from = phone ? [G.x + G.w / 2, S.y + S.h] : [S.x + S.w, S.mid];
  c.strokeStyle = rgb(trunk);
  c.lineWidth = 4;
  c.setLineDash(scene.down ? [5, 8] : []);
  c.beginPath();
  c.moveTo(...from);
  c.lineTo(...fork);
  c.stroke();
  c.setLineDash([]);
  const A = still.matches ? 9 : (clock() - o.started) / 0.9;
  const ends = [...o.box.querySelectorAll("[data-watcher]")].map((el) => box(o, el));
  const edge = Math.min(...ends.map((b) => b.x));
  const top = Math.min(...ends.map((b) => b.y));
  // Only the near side of the grid is in reach of the gap.
  for (const b of ends.filter((b) => (phone ? b.y === top : b.x === edge))) {
    const to = phone ? [b.x + b.w / 2, b.y] : [b.x, b.mid];
    const P = phone
      ? [fork, [fork[0], fork[1] + 24], [to[0], to[1] - 24], to]
      : [fork, [fork[0] + 34, fork[1]], [to[0] - 34, to[1]], to];
    wire(c, P, colours.page, !scene.down, !scene.down && A < 1.4 ? A : null);
  }
}

const FILES = {
  handler: [0.5, 0.12],
  "openapi.yaml": [0.2, 0.28],
  "types.ts": [0.8, 0.3],
  "client.generated.ts": [0.5, 0.47],
  "validation.ts": [0.18, 0.64],
  "permissions.ts": [0.81, 0.63],
  "form-errors.ts": [0.22, 0.88],
  "api-errors.ts": [0.79, 0.87],
  page: [0.5, 0.76],
};
const COPIES = [
  ["handler", "openapi.yaml"], ["handler", "types.ts"], ["openapi.yaml", "client.generated.ts"],
  ["types.ts", "client.generated.ts"], ["types.ts", "validation.ts"], ["handler", "validation.ts"],
  ["handler", "permissions.ts"], ["client.generated.ts", "page"], ["validation.ts", "page"],
  ["permissions.ts", "page"], ["form-errors.ts", "page"], ["api-errors.ts", "page"],
  ["api-errors.ts", "handler"], ["form-errors.ts", "validation.ts"], ["openapi.yaml", "api-errors.ts"],
  ["validation.ts", "openapi.yaml"],
];
const READS = ["form", "server", "docs", "button", "messages", "page"];

function label(c, [x, y], text, hit, colour, small) {
  const faint = dark() ? "#5d5481" : "#8d84ac";
  const paper = dark() ? "#0b0912" : "#f7f5fd";
  c.font = `600 ${small ? 9.5 : 12.5}px ${FONT}`;
  const w = c.measureText(text).width + (small ? 10 : 18);
  const h = small ? 20 : 27;
  c.globalAlpha = 1;
  c.fillStyle = hit ? colour : paper;
  c.fillRect(x - w / 2, y - h / 2, w, h);
  c.strokeStyle = hit ? colour : faint;
  c.lineWidth = 1;
  c.strokeRect(x - w / 2, y - h / 2, w, h);
  c.fillStyle = hit ? (dark() ? "#0b0912" : "#ffffff") : dark() ? "#d9d3ec" : "#14121f";
  c.fillText(text, x, y + 0.5);
}

function link(c, a, b, colour, alpha, f) {
  c.strokeStyle = colour;
  c.globalAlpha = alpha;
  c.lineWidth = 1;
  c.beginPath();
  c.moveTo(...a);
  c.lineTo(...b);
  c.stroke();
  if (f == null) return;
  c.fillStyle = colour;
  c.globalAlpha = 0.9;
  c.fillRect(lerp(a[0], b[0], f) - 1.5, lerp(a[1], b[1], f) - 1.5, 3, 3);
}

function graph(o, c, w, h, t) {
  const { hit, stack } = o.scene;
  const small = w < 400;
  const faint = dark() ? "#5d5481" : "#a79fc4";
  const age = still.matches ? 99 : clock() - o.started;
  const hot = dark() ? "#ff5c8a" : "#c81e5b";
  if (stack) {
    const lit = (k) => hit.includes(k) && hit.indexOf(k) < age / 0.55;
    const at = Object.fromEntries(
      Object.entries(FILES).map(([k, v], i) => [
        k,
        [v[0] * w + Math.sin(t * 0.8 + i * 2) * 5, v[1] * h + Math.cos(t * 0.7 + i * 1.7) * 5],
      ]),
    );
    COPIES.forEach(([a, b], i) => {
      const on = lit(a) && lit(b);
      link(c, at[a], at[b], on ? hot : faint, on ? 1 : 0.6, on ? (t * 0.25 + i * 0.17) % 1 : null);
    });
    for (const [k, p] of Object.entries(at)) label(c, p, k, lit(k), hot, small);
    return;
  }
  const good = dark() ? "#7ee2a8" : "#14703c";
  const compiled = dark() ? "#b08cff" : "#6a2be0";
  const middle = [w / 2, h * 0.47];
  READS.forEach((k, i) => {
    const a = -Math.PI / 2 + (i * Math.PI) / 3 + Math.sin(t * 0.3) * 0.04;
    const p = [middle[0] + Math.cos(a) * w * 0.36, middle[1] + Math.sin(a) * h * 0.38];
    const on = hit.includes(k) && age > 0.5;
    link(c, middle, p, on ? good : faint, 0.8, on ? (t * 0.3 + i * 0.17) % 1 : null);
    label(c, p, k, on, k === "page" ? compiled : good, small);
  });
  label(c, middle, "rename_widget", true, hot, small);
}

// ---- when to draw

const PAINTERS = { sky, band, lab, wires, stream, shared, graph };
const all = new WeakMap();
const showing = new Set();
let running = false;
let last = 0;

function paint(o) {
  const c = o.canvas.getContext("2d");
  const scale = Math.min(2, window.devicePixelRatio || 1);
  const w = o.box.clientWidth;
  const h = o.kind === "graph" ? o.canvas.clientHeight : o.box.clientHeight;
  if (!w || !h) return;
  if (o.w !== w || o.h !== h || o.scale !== scale) {
    Object.assign(o, { w, h, scale });
    o.canvas.width = w * scale;
    o.canvas.height = h * scale;
  }
  c.setTransform(scale, 0, 0, scale, 0, 0);
  c.clearRect(0, 0, w, h);
  c.textAlign = "center";
  c.textBaseline = "middle";
  PAINTERS[o.kind](o, c, w, h, still.matches ? 1 : clock());
  c.globalAlpha = 1;
}

function tick(ms) {
  for (const o of showing) if (!o.canvas.isConnected) showing.delete(o);
  if (!showing.size || still.matches) {
    running = false;
    return;
  }
  if (ms - last > 32) {
    last = ms;
    showing.forEach(paint);
  }
  requestAnimationFrame(tick);
}

function wake() {
  if (running || still.matches) return;
  running = true;
  requestAnimationFrame(tick);
}

const seen = new IntersectionObserver((entries) => {
  for (const e of entries) {
    const o = all.get(e.target);
    if (!o) continue;
    if (e.isIntersecting) {
      showing.add(o);
      paint(o);
    } else {
      showing.delete(o);
    }
  }
  wake();
});
// Resizing a canvas clears it, so it is painted again at once.
const sized = new ResizeObserver((entries) => {
  for (const e of entries) {
    const o = all.get(e.target.querySelector(":scope > canvas[data-drawn]"));
    if (o && o.canvas.isConnected) paint(o);
  }
});
const repaint = () => {
  shade.at = -1;
  showing.forEach(paint);
  wake();
};
still.addEventListener("change", repaint);
matchMedia("(prefers-color-scheme: dark)").addEventListener("change", repaint);
document.fonts?.ready.then(repaint);

// Draw `scene` on `canvas` from now on: call it again whenever the scene changes. `turn`, when it
// differs, restarts the part that plays once.
export function draw(canvas, kind, scene, turn) {
  let o = all.get(canvas);
  if (!o) {
    o = { canvas, box: canvas.parentElement, kind, ripples: [], sent: -9, started: -9, turn };
    if (kind === "graph") o.started = clock();
    all.set(canvas, o);
    canvas.dataset.drawn = "";
    seen.observe(canvas);
    sized.observe(o.box);
    if (kind === "sky") stir(o);
  }
  if (o.turn !== turn) {
    o.turn = turn;
    o.started = clock();
  }
  o.scene = scene;
  o.zones = null;
  if (still.matches || !showing.has(o)) paint(o);
  wake();
}

// Send a beam from the sun across the sea.
export function send(canvas) {
  const o = all.get(canvas);
  if (!o) return;
  const first = places(o.w, o.h, o.scene)[0];
  o.sent = clock();
  o.ripples.push({ x: first ? first.x : o.w / 2, y: o.h * 0.7, t: clock() });
}

const glide = () => (still.matches ? "auto" : "smooth");

// Scroll until `el` starts `gap` below the top of the window.
export function bring(el, gap) {
  const y = el.getBoundingClientRect().top + scrollY - gap;
  scrollTo({ top: y, behavior: glide() });
}

// Scroll the least that shows `el` between the top of the window and `under`, the drawer's height.
export function show(el, under) {
  const r = el.getBoundingClientRect();
  const floor = innerHeight - under - 16;
  let by = 0;
  if (r.bottom > floor) by = Math.min(r.bottom - floor, r.top - 80);
  else if (r.top < 80) by = r.top - 80;
  if (by) scrollBy({ top: by, behavior: glide() });
}

// Let `handle` drag `panel`'s height. A drag ends in `opened`; a plain click is left alone.
export function grip(handle, panel, opened) {
  let from = null;
  handle.onpointerdown = (e) => {
    from = { y: e.clientY, h: panel.offsetHeight, moved: false };
    handle.setPointerCapture(e.pointerId);
  };
  handle.onpointermove = (e) => {
    if (!from) return;
    const by = from.y - e.clientY;
    if (Math.abs(by) > 4) from.moved = true;
    if (!from.moved) return;
    panel.dataset.dragging = "";
    panel.style.height = `${Math.max(46, Math.min(innerHeight * 0.85, from.h + by))}px`;
  };
  handle.onpointerup = () => {
    const was = from;
    from = null;
    if (!was?.moved) return;
    delete panel.dataset.dragging;
    const open = panel.offsetHeight > 130;
    if (!open || panel.offsetHeight < 260) panel.style.height = "";
    handle.addEventListener("click", (e) => e.stopPropagation(), { capture: true, once: true });
    opened(open);
  };
  handle.onpointercancel = () => {
    from = null;
    delete panel.dataset.dragging;
  };
}

// Scroll to the section the URL names, which the browser can't do for text that loads later.
export function land() {
  const id = decodeURIComponent(location.hash.slice(1));
  if (id) document.getElementById(id)?.scrollIntoView();
}

// Tell `reached` which of `article`'s sections is being read.
export function track(article, reached) {
  let now = "";
  const look = () => {
    if (!article.isConnected) return removeEventListener("scroll", look);
    const past = [...article.querySelectorAll("h2[id]")].filter((h) => h.getBoundingClientRect().top < 160);
    const id = past.at(-1)?.id ?? "";
    if (id !== now) reached((now = id));
  };
  addEventListener("scroll", look, { passive: true });
  look();
}
