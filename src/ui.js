// The user interface. Everything a learner types is shown with text nodes, never as HTML.
(function (FL) {
  "use strict";

  const { game, rules } = FL;
  const STAGES = [
    { id: "attack", name: "Attack", verb: "Break it" },
    { id: "detect", name: "Detect", verb: "Catch yourself" },
    { id: "fix", name: "Fix", verb: "Repair the code" },
    { id: "report", name: "Report", verb: "Look back" },
  ];
  const STORAGE_KEY = "flipside.finished";
  const main = document.getElementById("main");
  const announcer = document.getElementById("announce");
  const states = new Map();

  function loadFinished() {
    try {
      const saved = JSON.parse(localStorage.getItem(STORAGE_KEY));
      return new Set(Array.isArray(saved) ? saved : []);
    } catch {
      return new Set();
    }
  }
  const finished = loadFinished();
  function markFinished(id) {
    finished.add(id);
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify([...finished]));
    } catch { /* Private browsing: progress lasts until the tab closes. */ }
  }

  // h("p", { class: "x", onclick: fn }, "text", child)
  function h(tag, props, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(props ?? {})) {
      if (value === undefined || value === null || value === false) continue;
      if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
      else if (key === "value") node.value = value;
      else node.setAttribute(key, value === true ? "" : value);
    }
    node.append(...children.flat(Infinity).filter((c) => c !== null && c !== undefined && c !== false));
    return node;
  }
  const announce = (text) => { announcer.textContent = text; };

  function stateOf(mission) {
    if (!states.has(mission.id)) {
      states.set(mission.id, {
        form: Object.fromEntries(mission.attack.fields.map((f) => [f.name, f.value])),
        own: [], lastSent: 0, breached: false,
        rule: { match: "all", conditions: [{ field: Object.keys(mission.fields)[0], op: "contains", value: "" }], count: null },
        ruleResult: null, ruleProblem: null, detected: false,
        fixIndex: null, triedFixes: new Map(), fixed: false,
        hints: { attack: 0, detect: 0 },
      });
    }
    return states.get(mission.id);
  }
  const isOpen = (state, stage) =>
    ({ attack: true, detect: state.breached, fix: state.detected, report: state.fixed })[stage];

  // ---------- Home ----------

  function homePage() {
    const done = FL.missions.filter((m) => finished.has(m.id)).length;
    return [
      h("section", { class: "intro" },
        h("h1", { tabindex: "-1" }, "Attack it. Catch yourself. Fix it."),
        h("p", {}, "In Flipside you break into a small pretend app. Then you switch sides: your own attack is now sitting in the logs, and you have to find it. Finally you repair the code and replay your attack to see if the repair holds."),
        h("p", {}, "You don't need any experience. Start with mission 1.")),
      h("section", {},
        h("h2", {}, "Missions"),
        h("p", { class: "quiet" }, `${done} of ${FL.missions.length} finished`),
        h("ol", { class: "missions" }, FL.missions.map((m, i) =>
          h("li", {}, h("a", { href: `#${m.id}/attack` },
            h("span", { class: "number", "aria-hidden": "true" }, String(i + 1)),
            h("span", { class: "about" },
              h("strong", {}, m.title),
              h("span", {}, m.summary)),
            h("span", { class: "kind" }, m.weakness, finished.has(m.id) ? h("b", {}, "Finished") : null)))))),
      h("section", { class: "promise" },
        h("h2", {}, "Practise only where you have permission"),
        h("p", {}, "The techniques here are real, and the apps are not. Trying them on a real website without permission is illegal in most countries, even if you mean well.")),
    ];
  }

  // ---------- Shared parts ----------

  function stageBar(mission, state, current) {
    return h("nav", { class: "stages", "aria-label": "Stages" }, h("ol", {}, STAGES.map((s) => {
      const inside = [h("strong", {}, s.name), h("span", {}, s.verb)];
      return h("li", {}, isOpen(state, s.id)
        ? h("a", { href: `#${mission.id}/${s.id}`, "aria-current": s.id === current ? "step" : null }, inside)
        : h("span", { class: "locked" }, inside, h("span", { class: "visually-hidden" }, " (finish the stage before it first)")));
    })));
  }

  const nextButton = (mission, stage, text) => h("a", { class: "button", href: `#${mission.id}/${stage}` }, text);
  const notice = (kind, title, ...body) => h("div", { class: `notice ${kind}` }, h("strong", {}, title), body);

  function hintBox(state, stage, hints) {
    const shown = state.hints[stage];
    return h("section", { class: "hints" },
      h("h3", {}, "Stuck?"),
      shown ? h("ol", {}, hints.slice(0, shown).map((text) => h("li", {}, text))) : null,
      shown < hints.length
        ? h("button", {
          type: "button", class: "plain", id: `hint-${stage}`,
          onclick: () => { state.hints[stage]++; announce(hints[shown]); render(); },
        }, shown === hints.length - 1 ? "Show me the answer" : shown ? "Another hint" : "Give me a hint")
        : null);
  }

  function logTable(mission, entries, judged) {
    const fields = Object.keys(mission.fields);
    return h("div", { class: "scroll", tabindex: "0", role: "region", "aria-label": "Server log" },
      h("table", {},
        h("thead", {}, h("tr", {}, h("th", { scope: "col" }, "time"),
          fields.map((f) => h("th", { scope: "col", title: mission.fields[f] }, f)),
          h("th", { scope: "col" }, judged ? "your rule" : "note"))),
        h("tbody", {}, entries.map((e) => h("tr", { class: `${e.actor} ${(e.result ?? "").replace(" ", "-")}` },
          h("td", {}, game.clock(e.at)),
          fields.map((f) => h("td", { class: "value" }, String(e.log[f]))),
          h("td", { class: "verdict" }, [e.actor === "you" ? "you" : "", e.result ?? ""].filter(Boolean).join(", "))))))
    );
  }

  const codeBlock = (fn, label) => h("pre", { tabindex: "0", role: "region", "aria-label": label }, h("code", {}, game.sourceOf(fn)));

  // ---------- Stage 1: attack ----------

  function attackStage(mission, state) {
    const { attack } = mission;
    const played = game.play(mission, mission.vulnerable, state.own);
    const latest = played.slice(-state.lastSent || played.length);
    const last = latest.find((e) => mission.goalReached(e.request, e.response)) ?? latest.at(-1);
    const full = state.own.length >= game.MAX_REQUESTS;

    const submit = (event) => {
      event.preventDefault();
      const before = state.own.length;
      state.own = game.send(mission, state.own, { ...state.form });
      state.lastSent = state.own.length - before;
      state.ruleResult = null;
      state.triedFixes.clear();
      const now = game.play(mission, mission.vulnerable, state.own).slice(before);
      const won = now.some((e) => mission.goalReached(e.request, e.response));
      if (won) state.breached = true;
      announce(won ? "Goal reached." : `The server answered with status ${now.at(-1).response.status}.`);
      render();
    };

    const fields = attack.fields.map((f) => {
      const id = `field-${f.name}`;
      const props = {
        id, value: state.form[f.name], autocomplete: "off", spellcheck: "false", autocapitalize: "off",
        maxlength: "2000", oninput: (e) => { state.form[f.name] = e.target.value; },
      };
      return h("div", { class: "field" },
        h("label", { for: id }, f.label),
        h("div", { class: f.prefix ? "address" : null },
          f.prefix ? h("span", {}, f.prefix) : null,
          f.multiline ? h("textarea", { ...props, rows: "4" }) : h("input", { ...props, type: "text" })),
        f.preset ? h("button", {
          type: "button", class: "plain", id: `preset-${f.name}`,
          onclick: () => { state.form[f.name] = f.preset.value; render(); },
        }, f.preset.label) : null);
    });

    return [
      h("p", { class: "goal" }, h("strong", {}, "Your goal: "), attack.goal),
      h("div", { class: "columns" },
        h("section", { class: "window" },
          h("h3", {}, attack.app),
          h("form", { onsubmit: submit }, fields, h("button", { id: "send", disabled: full }, attack.button)),
          full ? h("p", {}, "The simulated server has stopped accepting requests. Clear your requests to continue.") : null,
          last ? h("div", { class: "answer" },
            latest.length > 1 ? h("p", { class: "quiet" }, `${latest.length} requests sent. The most interesting answer:`) : null,
            h("p", { class: "status" }, `Status ${last.response.status}`),
            h("p", {}, last.response.message
              ?? `The forum now shows: ${FL.html.textOf(last.response.html ?? "") || "(nothing visible)"}`)) : null),
        h("section", { class: "inside" },
          h("h3", {}, "Inside the server"),
          h("p", { class: "quiet" }, "A real attacker can't see this. You can, because you are here to learn."),
          codeBlock(mission.vulnerable, "The server's code"),
          last ? h("dl", { class: "trace" }, last.traces.map((t) => [h("dt", {}, t.label), h("dd", {}, t.text)])) : null)),
      state.breached ? notice("good", "You're in.", h("p", {}, attack.success),
        nextButton(mission, "detect", "Switch sides: find yourself in the logs")) : null,
      hintBox(state, "attack", attack.hints),
      state.own.length ? h("section", {},
        h("h3", {}, "The trail you are leaving"),
        h("p", { class: "quiet" }, "Every request is written to the server's log. These lines are your evidence later."),
        logTable(mission, played),
        h("button", {
          type: "button", class: "plain", id: "clear",
          onclick: () => { states.delete(mission.id); announce("Mission restarted."); render(); },
        }, "Clear my requests and restart this mission")) : null,
    ];
  }

  // ---------- Stage 2: detect ----------

  function ruleBuilder(mission, state) {
    const { rule } = state;
    const fields = Object.keys(mission.fields);
    // Text boxes only update the state. Anything that changes the form's shape also redraws it.
    const changed = (redraw) => {
      state.ruleResult = null;
      state.ruleProblem = null;
      if (redraw) render();
    };
    const select = (id, label, value, options, onpick) => h("select", {
      id, "aria-label": label, onchange: (e) => { onpick(e.target.value); changed(true); },
    }, options.map(([v, text]) => h("option", { value: v, selected: v === value }, text)));

    const test = (event) => {
      event.preventDefault();
      state.ruleProblem = rules.problemWith(rule, fields);
      state.ruleResult = state.ruleProblem ? null : game.testRule(mission, state.own, rule);
      const r = state.ruleResult;
      if (r?.passed) state.detected = true;
      announce(state.ruleProblem ?? `${r.caught} attacks caught, ${r.missed} missed, ${r.falseAlarms} false alarms.`);
      render();
    };

    return h("form", { class: "rule", onsubmit: test },
      h("h3", {}, "Your detection rule"),
      h("p", { class: "sentence" }, "Raise an alert when ",
        select("match", "How to combine conditions", rule.match, [["all", "all"], ["any", "any"]], (v) => (rule.match = v)),
        " of these are true:"),
      rule.conditions.map((c, i) => h("div", { class: "condition" },
        select(`field-${i}`, `Condition ${i + 1}: field`, c.field, fields.map((f) => [f, f]), (v) => (c.field = v)),
        select(`op-${i}`, `Condition ${i + 1}: comparison`, c.op,
          Object.entries(rules.OPERATORS).map(([k, o]) => [k, o.label]), (v) => (c.op = v)),
        h("input", {
          id: `value-${i}`, type: "text", value: c.value, "aria-label": `Condition ${i + 1}: value`,
          autocomplete: "off", spellcheck: "false", autocapitalize: "off", maxlength: "500",
          oninput: (e) => { c.value = e.target.value; changed(false); },
        }),
        rule.conditions.length > 1 ? h("button", {
          type: "button", class: "plain", "aria-label": `Remove condition ${i + 1}`,
          onclick: () => { rule.conditions.splice(i, 1); changed(true); },
        }, "Remove") : null)),
      rule.conditions.length < 6 ? h("button", {
        type: "button", class: "plain", id: "add-condition",
        onclick: () => { rule.conditions.push({ field: fields[0], op: "contains", value: "" }); changed(true); },
      }, "Add a condition") : null,
      h("div", { class: "sentence" },
        h("label", {}, h("input", {
          type: "checkbox", id: "counting", checked: Boolean(rule.count),
          onchange: (e) => { rule.count = e.target.checked ? { atLeast: 2, by: fields[0] } : null; changed(true); },
        }), " Only when it happens repeatedly"),
        rule.count ? [": at least ", h("input", {
          id: "at-least", type: "number", min: "2", max: "100", "aria-label": "Number of events", value: String(rule.count.atLeast),
          oninput: (e) => { rule.count.atLeast = Number(e.target.value); changed(false); },
        }), ` times in ${rules.WINDOW_SECONDS} seconds with the same `,
        select("count-by", "Group events by", rule.count.by, fields.map((f) => [f, f]), (v) => (rule.count.by = v))] : null),
      state.ruleProblem ? h("p", { class: "problem" }, state.ruleProblem) : null,
      h("button", { id: "test-rule" }, "Test my rule"));
  }

  function detectStage(mission, state) {
    const result = state.ruleResult;
    const entries = result?.entries ?? game.history(mission, state.own, false);
    const yours = game.history(mission, state.own, false).some((e) => e.actor === "you" && e.label === "attack");
    return [
      h("p", { class: "goal" }, h("strong", {}, "Your goal: "),
        "Write a rule that catches every attack and accuses no honest visitor."),
      h("p", {}, "You now work for the company you just attacked. The log below mixes your requests with those of ordinary visitors. Your rule is also tested on later traffic from other attackers, who do things a little differently."),
      yours ? null : notice("plain", "You were too quick to leave a pattern.",
        h("p", {}, "None of your own requests stand out in this log, so your rule will be judged on the other attackers.")),
      ruleBuilder(mission, state),
      result ? notice(result.passed ? "good" : "bad",
        result.passed ? "Caught yourself, and everyone else." : "Not there yet.",
        h("p", { class: "score" }, `${result.caught} attack ${result.caught === 1 ? "line" : "lines"} caught, ${result.missed} missed, ${result.falseAlarms} false ${result.falseAlarms === 1 ? "alarm" : "alarms"}.`),
        result.passed ? [h("p", {}, mission.detect.lesson), nextButton(mission, "fix", "Now fix the code")]
          : h("p", {}, "Read the marked lines in the log. What do the missed attacks have in common? What makes the honest visitors different?")) : null,
      hintBox(state, "detect", mission.detect.hints),
      h("section", {},
        h("h3", {}, result ? "The log, with your rule's results" : "The log"),
        logTable(mission, entries, Boolean(result)),
        h("details", {}, h("summary", {}, "What do these fields mean?"),
          h("dl", { class: "words" }, Object.entries(mission.fields).map(([k, v]) => [h("dt", {}, k), h("dd", {}, v)])))),
    ];
  }

  // ---------- Stage 3: fix ----------

  function requestText(mission, entry) {
    const hidden = new Set(["password"]);
    return Object.entries(entry.request).filter(([k]) => !hidden.has(k) && k !== "ip")
      .map(([k, v]) => `${k}: ${v}`).join(", ") + ` (status ${entry.response.status})`;
  }

  function fixStage(mission, state) {
    const choose = (i) => {
      state.fixIndex = i;
      const result = game.testFix(mission, state.own, mission.fixes[i]);
      state.triedFixes.set(i, result);
      if (result.passed) {
        state.fixed = true;
        markFinished(mission.id);
      }
      announce(result.passed ? "This fix holds." : `This fix fails: ${result.leaks.length} attacks still work, ${result.broken.length} honest requests break.`);
      render();
    };
    const list = (title, entries) => entries.length
      ? [h("h4", {}, title), h("ul", { class: "requests" }, entries.slice(0, 5).map((e) => h("li", {}, requestText(mission, e)))),
        entries.length > 5 ? h("p", { class: "quiet" }, `and ${entries.length - 5} more`) : null] : null;

    return [
      h("p", { class: "goal" }, h("strong", {}, "Your goal: "), "Choose the fix that stops every attack and still works for honest visitors."),
      h("p", {}, "Four colleagues each suggest a fix. Read the code, choose one, and Flipside will run it against your attack, the other attackers and the ordinary visitors."),
      h("details", {}, h("summary", {}, "Show the vulnerable code again"), codeBlock(mission.vulnerable, "Vulnerable code")),
      h("ol", { class: "fixes" }, mission.fixes.map((fix, i) => {
        const result = state.triedFixes.get(i);
        return h("li", { class: result ? (result.passed ? "good" : "bad") : null },
          h("h3", {}, fix.title),
          h("details", { open: state.fixIndex === i }, h("summary", {}, "Read the code"), codeBlock(fix.handler, `Code for: ${fix.title}`)),
          h("button", { type: "button", id: `fix-${i}`, onclick: () => choose(i) }, result ? "Run it again" : "Try this fix"),
          result ? h("div", { class: "outcome" },
            h("p", {}, h("strong", {}, result.passed
              ? `It holds. All ${result.total} requests replayed: no attack worked and nobody honest was blocked.`
              : "It doesn't hold.")),
            list("Attacks that still work", result.leaks),
            list("Honest requests that break", result.broken),
            h("p", {}, fix.why)) : null);
      })),
      state.fixed ? h("p", {}, nextButton(mission, "report", "See your incident report")) : null,
    ];
  }

  // ---------- Stage 4: report ----------

  // The attack line that best represents what the learner did.
  function bestAttack(mission, state) {
    const mine = game.history(mission, state.own, false).filter((e) => e.actor === "you");
    return mine.find((e) => mission.goalReached(e.request, e.response)) ?? mine.at(-1);
  }

  function sigmaFor(mission, state) {
    return rules.toSigma(state.winningRule, {
      title: `${mission.weakness}: ${mission.title}`, id: mission.id, fields: Object.keys(mission.fields),
    });
  }

  function reportText(mission, state) {
    // A fence longer than any run of backticks inside keeps typed text inside its block.
    const block = (language, text) => {
      const longest = Math.max(2, ...(text.match(/`+/g) ?? []).map((run) => run.length));
      const fence = "`".repeat(longest + 1);
      return `${fence}${language}\n${text.trimEnd()}\n${fence}`;
    };
    const attack = bestAttack(mission, state);
    const fix = mission.fixes.find((f) => f.right);
    const evidence = Object.entries(attack.log).map(([k, v]) => `${k}: ${v}`).join("\n");
    return [
      `# Incident report: ${mission.title}`,
      "A practice report from Flipside. The app and its users are simulated.",
      `**Weakness:** ${mission.weakness} ([${mission.reference.name}](${mission.reference.url}))`,
      "## What happened", mission.attack.success,
      "## Evidence from the log", block("text", `time: ${game.clock(attack.at)}\n${evidence}`),
      "## How we detect it", mission.detect.lesson, block("yaml", sigmaFor(mission, state)),
      "## How we fixed it", `${fix.title}. ${fix.why}`, block("js", game.sourceOf(fix.handler)),
      "## What to remember", mission.takeaway,
    ].join("\n\n") + "\n";
  }

  function download(name, text) {
    const url = URL.createObjectURL(new Blob([text], { type: "text/markdown" }));
    h("a", { href: url, download: name }).click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function reportStage(mission, state) {
    const next = FL.missions[FL.missions.indexOf(mission) + 1];
    return [
      h("p", { class: "takeaway" }, mission.takeaway),
      h("div", { class: "columns" },
        h("section", {}, h("h3", {}, "Words you can now use"),
          h("dl", { class: "words" }, Object.entries(mission.words).map(([k, v]) => [h("dt", {}, k), h("dd", {}, v)])),
          h("p", {}, "Professionals file this weakness as ",
            h("a", { href: mission.reference.url, target: "_blank", rel: "noopener noreferrer" }, `${mission.reference.name} (opens a new tab)`), ".")),
        h("section", {}, h("h3", {}, "Your rule in Sigma format"),
          h("p", { class: "quiet" }, "Sigma is an open format security teams use to share detection rules. This is the rule you wrote."),
          h("pre", { tabindex: "0", role: "region", "aria-label": "Sigma rule" }, h("code", {}, sigmaFor(mission, state))))),
      h("div", { class: "actions" },
        next ? h("a", { class: "button", href: `#${next.id}/attack` }, `Next mission: ${next.title}`)
          : h("a", { class: "button", href: "#" }, "Back to all missions"),
        h("button", {
          type: "button", class: "plain", id: "download",
          onclick: () => download(`flipside-${mission.id}.md`, reportText(mission, state)),
        }, "Download your incident report")),
    ];
  }

  // ---------- Routing ----------

  const VIEWS = { attack: attackStage, detect: detectStage, fix: fixStage, report: reportStage };

  function route() {
    const [id, wanted = "attack"] = location.hash.slice(1).split("/");
    const mission = FL.missions.find((m) => m.id === id);
    if (!mission) return { page: "home" };
    const state = stateOf(mission);
    let stage = Object.hasOwn(VIEWS, wanted) ? wanted : "attack";
    if (!isOpen(state, stage)) stage = STAGES.filter((s) => isOpen(state, s.id)).at(-1).id;
    // Keep the address honest, or the page would jump ahead as soon as a stage unlocks.
    if (stage !== wanted) history.replaceState(null, "", `#${id}/${stage}`);
    return { page: `${id}/${stage}`, mission, state, stage };
  }

  let currentPage = null;

  function render() {
    const { page, mission, state, stage } = route();
    const samePage = page === currentPage;
    const focused = samePage ? document.activeElement?.id : null;
    if (state?.ruleResult?.passed) state.winningRule = structuredClone(state.rule);

    document.body.dataset.stage = stage ?? "home";
    document.title = mission ? `${mission.title}: ${stage} | Flipside` : "Flipside";
    main.replaceChildren(...(mission ? [
      h("div", { class: "heading" },
        h("h1", { tabindex: "-1" }, mission.title),
        h("p", {}, mission.story)),
      stageBar(mission, state, stage),
      ...VIEWS[stage](mission, state).filter(Boolean),
    ] : homePage()));

    if (focused) document.getElementById(focused)?.focus({ preventScroll: true });
    if (!samePage && currentPage !== null) {
      window.scrollTo(0, 0);
      main.querySelector("h1").focus({ preventScroll: true });
    }
    currentPage = page;
  }

  // The hash is used for pages, so the skip link moves focus itself.
  document.getElementById("skip").addEventListener("click", (event) => {
    event.preventDefault();
    main.focus();
  });
  window.addEventListener("hashchange", render);
  render();
})(globalThis.Flipside);
