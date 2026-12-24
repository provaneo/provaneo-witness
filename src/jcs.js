// RFC 8785 canonicalisation, for the one shape this service signs: a checkpoint.
//
// A checkpoint holds strings and safe integers and nothing else, so this handles exactly
// those and refuses everything else rather than guessing. A canonicaliser that quietly
// accepts a float would produce bytes the Rust reader cannot reproduce, and the whole
// point of a countersignature is that two implementations agree on what was signed.

export function canonicalize(value) {
  let out = "";
  write(value);
  return new TextEncoder().encode(out);

  function write(v) {
    if (typeof v === "string") return writeString(v);
    if (typeof v === "number") return writeNumber(v);
    if (v !== null && typeof v === "object" && !Array.isArray(v)) return writeObject(v);
    throw new Error(`cannot canonicalise ${v === null ? "null" : typeof v}`);
  }

  function writeNumber(n) {
    if (!Number.isSafeInteger(n)) {
      throw new Error(`not a safe integer: ${n}`);
    }
    out += String(n);
  }

  function writeObject(o) {
    // Member names are sorted by UTF-16 code units. Every name here is ASCII, so the
    // default comparison is already that order, but the sort is written out rather than
    // assumed, because the day a name is not ASCII is the day this matters.
    const keys = Object.keys(o).sort(byCodeUnit);
    out += "{";
    keys.forEach((key, i) => {
      if (i > 0) out += ",";
      writeString(key);
      out += ":";
      write(o[key]);
    });
    out += "}";
  }

  function writeString(s) {
    out += '"';
    for (const c of s) {
      const code = c.codePointAt(0);
      if (c === '"') out += '\\"';
      else if (c === "\\") out += "\\\\";
      else if (code === 0x08) out += "\\b";
      else if (code === 0x09) out += "\\t";
      else if (code === 0x0a) out += "\\n";
      else if (code === 0x0c) out += "\\f";
      else if (code === 0x0d) out += "\\r";
      else if (code < 0x20) out += "\\u" + code.toString(16).padStart(4, "0");
      else out += c;
    }
    out += '"';
  }
}

function byCodeUnit(a, b) {
  const x = [...a].flatMap((c) => utf16(c));
  const y = [...b].flatMap((c) => utf16(c));
  for (let i = 0; i < Math.min(x.length, y.length); i++) {
    if (x[i] !== y[i]) return x[i] - y[i];
  }
  return x.length - y.length;
}

function utf16(c) {
  const units = [];
  for (let i = 0; i < c.length; i++) units.push(c.charCodeAt(i));
  return units;
}
