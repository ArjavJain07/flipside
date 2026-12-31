"use strict";
// Every mission, including new ones, has to pass these tests.
const { test, describe } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { FL, scripts, root } = require("./load.js");
const { game, rules } = FL;

const solve = (m) => game.send(m, [], m.attack.solution);
const show = (entries) => entries.map((e) => JSON.stringify(e.request)).join("\n");

test("every mission file is loaded by index.html", () => {
  for (const file of fs.readdirSync(path.join(root, "src/missions"))) {
    assert.ok(scripts.includes(`src/missions/${file}`), `${file} is missing from index.html`);
  }
  assert.equal(new Set(FL.missions.map((m) => m.id)).size, FL.missions.length, "mission ids must be unique");
});

for (const m of FL.missions) {
  describe(m.id, () => {
    test("the starting form does not already reach the goal", () => {
      const start = Object.fromEntries(m.attack.fields.map((f) => [f.name, f.value]));
      const played = game.play(m, m.vulnerable, game.send(m, [], start));
      assert.ok(!played.some((e) => m.goalReached(e.request, e.response)));
    });

    test("the solution reaches the goal and counts as an attack", () => {
      const played = game.history(m, solve(m), false).filter((e) => e.actor === "you");
      const wins = played.filter((e) => m.goalReached(e.request, e.response));
      assert.ok(wins.length);
      assert.ok(wins.every((e) => e.label === "attack"));
    });

    test("log fields are all explained", () => {
      const [entry] = game.history(m, [], false);
      assert.deepEqual(Object.keys(entry.log), Object.keys(m.fields));
    });

    test("the reference rule catches every attack without false alarms", () => {
      assert.equal(rules.problemWith(m.detect.solution, Object.keys(m.fields)), null);
      const result = game.testRule(m, solve(m), m.detect.solution);
      assert.ok(result.passed, show(result.entries.filter((e) => ["missed", "false alarm"].includes(e.result))));
      assert.ok(result.entries.some((e) => e.actor === "you" && e.result === "caught"));
      assert.ok(result.entries.some((e) => e.actor === "rival" && e.result === "caught"));
    });

    test("alerting on everything is not a winning rule", () => {
      const rule = { match: "all", conditions: [{ field: "ip", op: "contains", value: "." }], count: null };
      assert.ok(game.testRule(m, solve(m), rule).falseAlarms > 0);
    });

    test("exactly one fix is right, and only that one passes", () => {
      assert.equal(m.fixes.filter((f) => f.right).length, 1);
      for (const fix of m.fixes) {
        const result = game.testFix(m, solve(m), fix);
        assert.equal(result.passed, Boolean(fix.right),
          `${fix.title}\nstill leaks:\n${show(result.leaks)}\nbroken for:\n${show(result.broken)}`);
      }
    });

    test("the vulnerable code itself fails the fix check", () => {
      assert.ok(game.testFix(m, solve(m), { handler: m.vulnerable }).leaks.length);
    });
  });
}
