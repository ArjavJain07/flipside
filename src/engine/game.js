// Plays requests against a mission's simulated server and judges rules and fixes.
(function (FL) {
  "use strict";

  const YOUR_IP = "203.0.113.66";
  const YOUR_START = 300; // Seconds after 09:00, in the middle of the normal traffic.
  const MAX_REQUESTS = 200;

  FL.missions = [];
  FL.addMission = (mission) => FL.missions.push(mission);

  // What the operating system does with "." and ".." in a file path.
  FL.resolvePath = (path) => {
    const parts = [];
    for (const part of path.split("/")) {
      if (part === "..") parts.pop();
      else if (part && part !== ".") parts.push(part);
    }
    return "/" + parts.join("/");
  };

  // A stand-in for a password hash. Real apps must use bcrypt, scrypt or Argon2.
  FL.toyHash = (text) => {
    let h = 0x811c9dc5;
    for (const ch of text) h = Math.imul(h ^ ch.codePointAt(0), 0x01000193) >>> 0;
    return h.toString(16).padStart(8, "0");
  };

  // The tools every simulated server has. Missions add their own data on top.
  function createServer(mission) {
    const memory = [];
    const server = {
      now: 0,
      traces: [],
      trace: (label, text) => server.traces.push({ label, text }),
      hash: FL.toyHash,
      remember: (key) => memory.push({ key, at: server.now }),
      countRecent: (key, seconds) => memory.filter((m) => m.key === key && server.now - m.at <= seconds).length,
    };
    return Object.assign(server, mission.createServer(server));
  }

  // Sends every event, in time order, to one fresh server.
  function play(mission, handler, events) {
    const server = createServer(mission);
    return [...events].sort((a, b) => a.at - b.at).map((event) => {
      server.now = event.at;
      server.traces = [];
      let response;
      try {
        response = handler(event.request, server);
      } catch (error) {
        response = { status: 500, message: error.message };
      }
      return { ...event, response, traces: server.traces, log: mission.log(event.request, response) };
    });
  }

  // Turns what the learner typed into events that are added to their history.
  function send(mission, own, form) {
    const requests = mission.toRequests ? mission.toRequests(form) : [form];
    const gap = requests.length > 1 ? 1 : 7;
    let at = own.length ? own[own.length - 1].at : YOUR_START;
    const added = requests.map((request) => ({
      actor: "you",
      at: (at += gap),
      request: { ip: YOUR_IP, ...mission.session, ...request },
    }));
    return [...own, ...added].slice(0, MAX_REQUESTS);
  }

  const traffic = (mission, own, withRivals = true) => [
    ...own,
    ...mission.normal.map((e) => ({ ...e, actor: "normal" })),
    ...(withRivals ? mission.rivals.map((e) => ({ ...e, actor: "rival" })) : []),
  ];

  // Labels come from what each request really did to the vulnerable server.
  function label(mission, entries) {
    return entries.map((entry) => ({
      ...entry,
      label: entry.actor === "normal" ? "normal" : mission.isAttack(entry, entries) ? "attack" : "probe",
    }));
  }

  const history = (mission, own, withRivals) =>
    label(mission, play(mission, mission.vulnerable, traffic(mission, own, withRivals)));

  function testRule(mission, own, rule) {
    const entries = history(mission, own, true);
    const alerts = FL.rules.run(rule, entries);
    const caughtSources = new Set(entries.filter((e, i) => alerts[i] && e.label === "attack").map((e) => e.log.ip));
    const judged = entries.map((entry, i) => {
      let result = "";
      if (entry.label === "normal" && alerts[i]) result = "false alarm";
      if (entry.label === "attack") {
        const caught = mission.scoreBySource ? caughtSources.has(entry.log.ip) : alerts[i];
        result = caught ? "caught" : "missed";
      }
      return { ...entry, alert: alerts[i], result };
    });
    const count = (result) => judged.filter((e) => e.result === result).length;
    const score = { caught: count("caught"), missed: count("missed"), falseAlarms: count("false alarm") };
    return { entries: judged, ...score, passed: score.missed === 0 && score.falseAlarms === 0 };
  }

  // Replays the same traffic against patched code.
  function testFix(mission, own, fix) {
    const before = history(mission, own, true);
    const after = play(mission, fix.handler, traffic(mission, own, true));
    const leaks = [];
    const broken = [];
    after.forEach((entry, i) => {
      if (entry.actor === "normal") {
        const ok = entry.response.status === (entry.expect ?? 200)
          && (!mission.works || mission.works(entry.request, entry.response));
        if (!ok) broken.push(entry);
      } else if (!(mission.judgeAttacksOnly && before[i].label !== "attack")
        && mission.compromised(entry.request, entry.response)) {
        leaks.push(entry);
      }
    });
    return { leaks, broken, total: after.length, passed: !leaks.length && !broken.length };
  }

  // The code on screen is the code that runs, so it is read from the function itself.
  function sourceOf(fn) {
    const lines = fn.toString().split("\n");
    const indents = lines.slice(1).filter((l) => l.trim()).map((l) => /^ */.exec(l)[0].length);
    const extra = indents.length ? Math.min(...indents) : 0;
    return lines.map((l, i) => (i ? l.slice(extra) : l)).join("\n");
  }

  const clock = (at) => new Date((9 * 3600 + at) * 1000).toISOString().slice(11, 19);

  FL.game = { play, send, history, testRule, testFix, sourceOf, clock, MAX_REQUESTS };
})((globalThis.Flipside ??= {}));
