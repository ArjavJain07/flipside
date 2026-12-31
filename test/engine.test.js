"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { FL } = require("./load.js");
const { sql, html, rules, game } = FL;

const mission = (id) => FL.missions.find((m) => m.id === id);
const people = { people: [{ name: "Ann", age: 30 }, { name: "O'Neil", age: 41 }] };
const names = (query, params) => sql.query(people, query, params).map((r) => r.name);

test("SQL: filters, precedence, comments and parameters", () => {
  assert.deepEqual(names("SELECT * FROM people WHERE age > 35"), ["O'Neil"]);
  assert.deepEqual(names("SELECT name FROM people WHERE name = 'O''Neil'"), ["O'Neil"]);
  assert.deepEqual(names("SELECT * FROM people WHERE name = 'Ann' OR 1=1 AND 1=2"), ["Ann"]);
  assert.deepEqual(names("SELECT * FROM people WHERE name = 'Ann' -- AND age = 1"), ["Ann"]);
  assert.deepEqual(names("SELECT * FROM people WHERE NOT name LIKE 'a%'"), ["O'Neil"]);
  assert.deepEqual(names("SELECT * FROM people WHERE name = ?", ["' OR 1=1 --"]), []);
  assert.deepEqual(names("SELECT name FROM people UNION SELECT 'x'"), ["Ann", "O'Neil", "x"]);
});

test("SQL: mistakes are reported, not ignored", () => {
  for (const bad of ["SELECT * FROM people WHERE name = 'x", "SELECT * FROM nowhere", "SELECT * FROM people; DROP",
    "SELECT shoe FROM people", "SELECT * FROM people UNION SELECT 1", "", "SELECT * FROM constructor"]) {
    assert.throws(() => sql.query(people, bad), /SQL error/, bad);
  }
});

test("HTML: finds the ways a page can run code", () => {
  for (const bad of ["<script>x()</script>", "<ScRiPt src=//e></sCrIpT>", "<img src=x onerror=x()>", "<svg/onload=x()>",
    "<a href='java\nscript:x()'>a</a>", "<a href=\"&#106;avascript:x()\">a</a>", "<p title='>' onclick=x()>a</p>",
    "<iframe srcdoc=\"&lt;script&gt;x()&lt;/script&gt;\"></iframe>"]) {
    assert.ok(html.findScripts(bad).length, bad);
  }
  for (const fine of ["hello", "I <3 you", "&lt;script&gt;x()&lt;/script&gt;", "<b>onload=x</b>",
    "<!-- <script>x()</script> -->", "<img src=x onerror=x()", "<a href='/javascript:'>a</a>"]) {
    assert.deepEqual(html.findScripts(fine), [], fine);
  }
  assert.equal(html.textOf("<li>a &lt; b &amp;amp; c</li>"), "a < b &amp; c");
});

test("paths resolve the way an operating system resolves them", () => {
  assert.equal(FL.resolvePath("/a/b/../c/./d.txt"), "/a/c/d.txt");
  assert.equal(FL.resolvePath("/a/../../../etc"), "/etc");
  assert.equal(FL.resolvePath("/a/....//b"), "/a/..../b");
});

test("rules: counting uses a sliding 60 second window per group", () => {
  const at = (seconds, ip) => ({ at: seconds, log: { ip, result: "failure" } });
  const rule = { match: "all", conditions: [{ field: "result", op: "equals", value: "failure" }], count: { atLeast: 3, by: "ip" } };
  assert.deepEqual(rules.run(rule, [at(0, "a"), at(30, "a"), at(31, "b"), at(60, "a")]), [true, true, false, true]);
  assert.deepEqual(rules.run(rule, [at(0, "a"), at(30, "a"), at(61, "a")]), [false, false, false]);
});

test("rules: incomplete rules are explained", () => {
  const rule = (value, count = null) => ({ match: "all", conditions: [{ field: "ip", op: "any_of", value }], count });
  assert.match(rules.problemWith(rule(" "), ["ip"]), /Fill in/);
  assert.match(rules.problemWith(rule(" , "), ["ip"]), /Fill in/);
  assert.match(rules.problemWith(rule("a", { atLeast: 1.5, by: "ip" }), ["ip"]), /whole number/);
  assert.match(rules.problemWith({ match: "all", conditions: [], count: null }, ["ip"]), /at least one/);
  assert.equal(rules.problemWith(rule("a"), ["ip"]), null);
});

test("rules: Sigma export", () => {
  const m = mission("someone-elses-invoice");
  const text = rules.toSigma(m.detect.solution, { title: m.title, id: m.id, fields: Object.keys(m.fields) });
  assert.match(text, /title: 'Someone else''s invoice'/);
  assert.match(text, /owner\|fieldref: user/);
  assert.match(text, /condition: not check_1 and not check_2/);
  const p = mission("the-same-ten-passwords");
  assert.match(rules.toSigma(p.detect.solution, { title: p.title, id: p.id, fields: Object.keys(p.fields) }),
    /type: event_count[\s\S]*- ip\n[\s\S]*gte: 5/);
});

test("naive rules fail for the reason each mission teaches", () => {
  const score = (id, field, op, value, count = null) => {
    const m = mission(id);
    return game.testRule(m, game.send(m, [], m.attack.solution), { match: "all", conditions: [{ field, op, value }], count });
  };
  assert.ok(score("someone-elses-invoice", "owner", "not_equals", "{user}").falseAlarms > 0, "staff");
  assert.ok(score("the-wrong-folder", "file", "contains", "../").falseAlarms > 0, "honest ../");
  assert.ok(score("the-wrong-folder", "opened_path", "not_starts", "/srv/site/docs").missed > 0, "missing slash");
  assert.ok(score("the-name-that-is-code", "name", "contains", "'").falseAlarms > 0, "O'Brien");
  assert.ok(score("the-same-ten-passwords", "result", "equals", "failure", { atLeast: 3, by: "ip" }).falseAlarms > 0, "typos");
  assert.ok(score("the-same-ten-passwords", "result", "equals", "failure", { atLeast: 5, by: "name" }).missed > 0, "spraying");
  assert.ok(score("the-comment-that-runs", "comment", "contains", "<script").missed > 0, "other tags");
});

test("a lucky early guess is a probe, so a rate limit is not blamed for it", () => {
  const m = mission("the-same-ten-passwords");
  const own = game.send(m, [], { name: "maya", passwords: "sunshine1" });
  assert.equal(game.history(m, own, false).find((e) => e.actor === "you").label, "probe");
  assert.ok(game.testFix(m, own, m.fixes.find((f) => f.right)).passed);
});

test("creative learner attacks are still stopped by the right fix", () => {
  const tries = {
    "the-name-that-is-code": [{ name: "nina'/**/--", password: "x" }, { name: "x' or 1=1 or 'a'='", password: "x" }, { name: "'", password: "" }],
    "the-wrong-folder": [{ file: "/../config/settings.txt" }, { file: "guides/./../../config//settings.txt" }, { file: "" }],
    "the-comment-that-runs": [{ comment: "<p onclick=x()>hi" }, { comment: "\"'><script>x()</script>" }, { comment: "" }],
    "someone-elses-invoice": [{ id: "1044" }, { id: "" }, { id: "9999" }],
    "the-same-ten-passwords": [{ name: "tomas", passwords: "a\nb\nc\nd\ne\nf\nwelcome2026" }, { name: "", passwords: "" }],
  };
  for (const [id, forms] of Object.entries(tries)) {
    const m = mission(id);
    const own = forms.reduce((list, form) => game.send(m, list, form), []);
    assert.ok(game.history(m, own, false).some((e) => e.actor === "you" && e.label === "attack"), id);
    assert.ok(game.testFix(m, own, m.fixes.find((f) => f.right)).passed, id);
  }
});

test("the source shown is the function that runs, without extra indentation", () => {
  const source = game.sourceOf(mission("the-wrong-folder").vulnerable);
  assert.match(source, /^function readFile\(request, server\) \{\n {2}const path/);
  assert.match(source, /\n\}$/);
});
