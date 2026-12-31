// Detection rules: does this log line look like an attack?
(function (FL) {
  "use strict";

  const WINDOW_SECONDS = 60;
  const listOf = (value) => value.split(",").map((v) => v.trim()).filter(Boolean);

  const OPERATORS = {
    contains: { label: "contains", test: (a, b) => a.includes(b) },
    any_of: { label: "contains any of (comma separated)", test: (a, b) => listOf(b).some((v) => a.includes(v)) },
    equals: { label: "is", test: (a, b) => a === b },
    not_equals: { label: "is not", test: (a, b) => a !== b },
    starts: { label: "starts with", test: (a, b) => a.startsWith(b) },
    not_starts: { label: "does not start with", test: (a, b) => !a.startsWith(b) },
  };

  // A value such as {user} means "whatever this log line has in its user field".
  function reference(value, fields) {
    const m = /^\{\s*([a-z_]+)\s*\}$/i.exec(value.trim());
    return m && fields.includes(m[1].toLowerCase()) ? m[1].toLowerCase() : null;
  }

  // Returns a sentence describing the problem, or null when the rule can run.
  function problemWith(rule, fields) {
    if (!rule.conditions.length) return "Add at least one condition.";
    for (const c of rule.conditions) {
      if (!fields.includes(c.field)) return "Choose a field for every condition.";
      if (!OPERATORS[c.op]) return "Choose a comparison for every condition.";
      if (!c.value.trim() || (c.op === "any_of" && !listOf(c.value).length)) {
        return `Fill in what "${c.field}" should be compared with.`;
      }
    }
    if (rule.count && !(Number.isInteger(rule.count.atLeast) && rule.count.atLeast >= 2)) {
      return "The number of events must be a whole number, 2 or more.";
    }
    return null;
  }

  function matches(rule, log) {
    const fields = Object.keys(log);
    const test = ({ field, op, value }) => {
      const ref = reference(value, fields);
      const wanted = ref ? log[ref] : value.trim();
      return OPERATORS[op].test(String(log[field]).toLowerCase(), String(wanted).toLowerCase());
    };
    return rule.match === "any" ? rule.conditions.some(test) : rule.conditions.every(test);
  }

  // entries: [{ at, log }] in time order. Returns one true/false per entry.
  function run(rule, entries) {
    const hits = entries.map((entry) => matches(rule, entry.log));
    if (!rule.count) return hits;
    const alerts = entries.map(() => false);
    entries.forEach((start, i) => {
      if (!hits[i]) return;
      const group = [];
      for (let j = i; j < entries.length && entries[j].at - start.at <= WINDOW_SECONDS; j++) {
        if (hits[j] && entries[j].log[rule.count.by] === start.log[rule.count.by]) group.push(j);
      }
      if (group.length >= rule.count.atLeast) group.forEach((j) => (alerts[j] = true));
    });
    return alerts;
  }

  // Sigma is the open format security teams use to share detection rules.
  function toSigma(rule, { title, id, fields }) {
    const quote = (text) => `'${String(text).replaceAll("'", "''")}'`;
    const plain = (text) => quote(String(text).replace(/[\\*?]/g, "\\$&"));
    const MODIFIER = { contains: "|contains", any_of: "|contains", starts: "|startswith", not_starts: "|startswith" };
    const lines = [];
    const names = rule.conditions.map((c, i) => {
      const name = `check_${i + 1}`;
      const ref = reference(c.value, fields);
      lines.push(`    ${name}:`);
      if (c.op === "any_of" && !ref) {
        lines.push(`        ${c.field}|contains:`, ...listOf(c.value).map((v) => `            - ${plain(v)}`));
      } else if (ref) {
        lines.push(`        ${c.field}|fieldref${MODIFIER[c.op] ?? ""}: ${ref}`);
      } else {
        lines.push(`        ${c.field}${MODIFIER[c.op] ?? ""}: ${plain(c.value.trim())}`);
      }
      return c.op.startsWith("not_") ? `not ${name}` : name;
    });
    const out = [
      `title: ${quote(title)}`,
      ...(rule.count ? [`name: ${id.replaceAll("-", "_")}`] : []),
      "status: experimental",
      "logsource:",
      "    product: flipside",
      `    service: ${id}`,
      "detection:",
      ...lines,
      `    condition: ${names.join(rule.match === "any" ? " or " : " and ")}`,
    ];
    if (rule.count) {
      out.push("---", `title: ${quote(`${title} (repeated)`)}`, "status: experimental", "correlation:",
        "    type: event_count", "    rules:", `        - ${id.replaceAll("-", "_")}`,
        "    group-by:", `        - ${rule.count.by}`, `    timespan: ${WINDOW_SECONDS}s`,
        "    condition:", `        gte: ${rule.count.atLeast}`);
    }
    return out.join("\n") + "\n";
  }

  FL.rules = { OPERATORS, WINDOW_SECONDS, problemWith, matches, run, toSigma };
})((globalThis.Flipside ??= {}));
