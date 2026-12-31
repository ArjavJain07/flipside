// A tiny, read-only SQL engine. It really parses and runs the query it is given,
// so injected SQL works here for the same reason it works on a real database.
// Supported: SELECT ... FROM ... [WHERE ...] [UNION SELECT ...], ? parameters, comments.
(function (FL) {
  "use strict";

  const KEYWORDS = new Set(["SELECT", "FROM", "WHERE", "AND", "OR", "NOT", "LIKE", "UNION", "ALL", "NULL"]);

  function tokenize(sql) {
    const tokens = [];
    let i = 0;
    while (i < sql.length) {
      const rest = sql.slice(i);
      let m;
      if ((m = /^\s+/.exec(rest)) || (m = /^--[^\n]*/.exec(rest)) || (m = /^\/\*[\s\S]*?\*\//.exec(rest))) {
        i += m[0].length;
      } else if (rest[0] === "'") {
        m = /^'((?:[^']|'')*)'/.exec(rest);
        if (!m) throw new Error("SQL error: a quote (') was opened but never closed");
        tokens.push({ type: "string", value: m[1].replaceAll("''", "'") });
        i += m[0].length;
      } else if ((m = /^\d+(\.\d+)?/.exec(rest))) {
        tokens.push({ type: "number", value: Number(m[0]) });
        i += m[0].length;
      } else if ((m = /^[a-z_][a-z0-9_]*/i.exec(rest))) {
        const upper = m[0].toUpperCase();
        tokens.push(KEYWORDS.has(upper) ? { type: upper } : { type: "name", value: m[0].toLowerCase() });
        i += m[0].length;
      } else if ((m = /^(<>|!=|<=|>=|[=<>(),*;?])/.exec(rest))) {
        tokens.push({ type: m[0] === "<>" ? "!=" : m[0] });
        i += m[0].length;
      } else {
        throw new Error(`SQL error: unexpected character ${rest[0]}`);
      }
    }
    return tokens;
  }

  function parse(sql) {
    const tokens = tokenize(sql);
    let at = 0;
    let params = 0;
    const peek = () => (tokens[at] ? tokens[at].type : "end of query");
    const accept = (type) => (peek() === type ? tokens[at++] : null);
    const expect = (type) => {
      const token = accept(type);
      if (!token) throw new Error(`SQL error: expected ${type} but found ${tokens[at]?.value ?? peek()}`);
      return token;
    };

    function primary() {
      const token = tokens[at++];
      if (token) {
        if (token.type === "string" || token.type === "number") return { kind: "value", value: token.value };
        if (token.type === "NULL") return { kind: "value", value: null };
        if (token.type === "name") return { kind: "column", name: token.value };
        if (token.type === "?") return { kind: "param", index: params++ };
        if (token.type === "(") {
          const inner = or();
          expect(")");
          return inner;
        }
      }
      throw new Error(`SQL error: did not expect ${token ? token.value ?? token.type : "the query to end"} here`);
    }
    function comparison() {
      let left = primary();
      while (["=", "!=", "<", ">", "<=", ">=", "LIKE"].includes(peek())) {
        left = { kind: tokens[at++].type, left, right: primary() };
      }
      return left;
    }
    function not() {
      return accept("NOT") ? { kind: "NOT", left: not() } : comparison();
    }
    function and() {
      let left = not();
      while (accept("AND")) left = { kind: "AND", left, right: not() };
      return left;
    }
    function or() {
      let left = and();
      while (accept("OR")) left = { kind: "OR", left, right: and() };
      return left;
    }
    function select() {
      expect("SELECT");
      let columns = "*";
      if (!accept("*")) {
        columns = [primary()];
        while (accept(",")) columns.push(primary());
      }
      const table = accept("FROM") ? expect("name").value : null;
      const where = accept("WHERE") ? or() : null;
      return { columns, table, where };
    }

    const selects = [select()];
    let keepDuplicates = true;
    while (accept("UNION")) {
      if (!accept("ALL")) keepDuplicates = false;
      selects.push(select());
    }
    accept(";");
    if (at < tokens.length) throw new Error(`SQL error: did not expect ${tokens[at].value ?? peek()} here`);
    return { selects, keepDuplicates };
  }

  const truthy = (value) => typeof value === "number" && value !== 0;

  function evaluate(node, row, params) {
    const go = (child) => evaluate(child, row, params);
    switch (node.kind) {
      case "value": return node.value;
      case "param":
        if (node.index >= params.length) throw new Error("SQL error: a ? has no value");
        return params[node.index];
      case "column":
        if (!row || !Object.hasOwn(row, node.name)) throw new Error(`SQL error: no such column: ${node.name}`);
        return row[node.name];
      case "NOT": return truthy(go(node.left)) ? 0 : 1;
      // Both sides are always evaluated so that a misspelt column is always reported.
      case "AND": { const a = go(node.left), b = go(node.right); return truthy(a) && truthy(b) ? 1 : 0; }
      case "OR": { const a = go(node.left), b = go(node.right); return truthy(a) || truthy(b) ? 1 : 0; }
    }
    const a = go(node.left);
    const b = go(node.right);
    if (a === null || b === null) return 0;
    switch (node.kind) {
      case "=": return a === b ? 1 : 0;
      case "!=": return a !== b ? 1 : 0;
      case "<": return a < b ? 1 : 0;
      case ">": return a > b ? 1 : 0;
      case "<=": return a <= b ? 1 : 0;
      case ">=": return a >= b ? 1 : 0;
      case "LIKE": {
        const pattern = String(b).replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replaceAll("%", ".*").replaceAll("_", ".");
        return new RegExp(`^${pattern}$`, "is").test(String(a)) ? 1 : 0;
      }
    }
    throw new Error(`SQL error: cannot evaluate ${node.kind}`);
  }

  function runSelect(select, tables, params) {
    if (select.table && !Object.hasOwn(tables, select.table)) {
      throw new Error(`SQL error: no such table: ${select.table}`);
    }
    if (!select.table && select.columns === "*") throw new Error("SQL error: SELECT * needs a table");
    const rows = select.table ? tables[select.table] : [null];
    return rows
      .filter((row) => !select.where || truthy(evaluate(select.where, row, params)))
      .map((row) => select.columns === "*"
        ? { ...row }
        : Object.fromEntries(select.columns.map((c, i) => [c.name ?? `column${i + 1}`, evaluate(c, row, params)])));
  }

  function query(tables, sql, params = []) {
    const { selects, keepDuplicates } = parse(sql);
    const widthOf = (s) => (s.columns === "*" ? Object.keys(tables[s.table]?.[0] ?? {}).length : s.columns.length);
    const results = selects.map((s) => runSelect(s, tables, params));
    if (selects.some((s) => widthOf(s) !== widthOf(selects[0]))) {
      throw new Error("SQL error: both sides of UNION need the same number of columns");
    }
    // As in a real database, a UNION's column names come from its first SELECT.
    const first = selects[0];
    const names = first.columns === "*"
      ? Object.keys(tables[first.table][0] ?? {})
      : first.columns.map((c, i) => c.name ?? `column${i + 1}`);
    let rows = results.flat().map((row) => Object.fromEntries(Object.values(row).map((v, i) => [names[i], v])));
    if (selects.length > 1 && !keepDuplicates) {
      const seen = new Set();
      rows = rows.filter((row) => {
        const key = JSON.stringify(row);
        return seen.has(key) ? false : seen.add(key);
      });
    }
    return rows;
  }

  FL.sql = { tokenize, parse, query };
})((globalThis.Flipside ??= {}));
