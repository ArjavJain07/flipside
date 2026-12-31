(function (FL) {
  "use strict";

  const PASSWORDS = {
    maya: "sunshine1", leo: "violet-anchor-52", tomas: "welcome2026", erin: "jar of honey 8",
    omar: "north-lantern-3", lucy: "quiet river 19", ravi: "copper-kite-66", zoe: "old map 27",
  };
  const LEAKED = ["123456", "password", "qwerty", "iloveyou", "football", "dragon", "monkey", "sunshine1", "letmein", "welcome2026"];
  const OFFICE = "198.51.100.90";
  const attempt = (name, password, ip) => ({ ip, name, password });
  const each = (start, ip, pairs) => pairs.map(([name, password], i) => ({ at: start + i, request: attempt(name, password, ip) }));
  const failed = (entry) => entry.response.status === 401;

  FL.addMission({
    id: "the-same-ten-passwords",
    title: "The same ten passwords",
    weakness: "Password guessing",
    reference: { name: "CWE-307", url: "https://cwe.mitre.org/data/definitions/307.html" },
    summary: "Let a list of leaked passwords do the work, then learn to spot a crowd of failures.",
    story: "You found the staff page of a flower shop. Maya works there. Lists of leaked passwords are easy to find, and people reuse passwords.",
    session: {},

    attack: {
      goal: "Sign in as maya.",
      app: "Flower shop: staff sign-in",
      fields: [
        { name: "name", label: "Name", value: "maya" },
        { name: "passwords", label: "Passwords to try, one per line", multiline: true, value: "123456",
          preset: { label: "Paste a leaked password list", value: LEAKED.join("\n") } },
      ],
      button: "Try them all",
      hints: [
        "One guess at a time is slow. The form accepts one password per line and tries them all.",
        "Use the button that pastes a leaked password list, then try them all.",
        "Name: maya. Paste the leaked list and press \"Try them all\". One of the ten works.",
      ],
      solution: { name: "maya", passwords: LEAKED.join("\n") },
      success: "Maya's password was on a public list, and the server let you guess as often as you liked. No clever trick was needed.",
    },
    toRequests: ({ name, passwords }) => {
      const list = passwords.split("\n").map((p) => p.trim()).filter(Boolean).slice(0, 40);
      return (list.length ? list : [""]).map((password) => ({ name: name.trim(), password }));
    },

    createServer: () => ({
      findUser: (name) => Object.hasOwn(PASSWORDS, name)
        ? { name, passwordHash: FL.toyHash(PASSWORDS[name]) } : undefined,
    }),
    vulnerable: function signIn(request, server) {
      const user = server.findUser(request.name);
      const correct = user && user.passwordHash === server.hash(request.password);
      if (!correct) return { status: 401, message: "Wrong password." };
      return { status: 200, message: `Welcome, ${user.name}!` };
    },
    goalReached: (request, response) => response.status === 200 && request.name === "maya",
    compromised: (request, response) => response.status === 200,
    judgeAttacksOnly: true,
    scoreBySource: true,
    // Guessing is an attack once one source fails five times within a minute.
    isAttack: (entry, entries) => {
      const fails = entries.filter((e) => e.log.ip === entry.log.ip && failed(e));
      if (!failed(entry)) return fails.filter((e) => e.at < entry.at && entry.at - e.at <= 60).length >= 5;
      return fails.some((start) => start.at <= entry.at && entry.at - start.at <= 60
        && fails.filter((e) => e.at >= start.at && e.at - start.at <= 60).length >= 5);
    },

    fields: {
      ip: "the network address the request came from",
      name: "the account someone tried to open",
      result: "failure or success",
      status: "200 signed in, 401 wrong password, 429 too many tries",
    },
    log: (request, response) => ({
      ip: request.ip,
      name: request.name,
      result: response.status === 200 ? "success" : "failure",
      status: response.status,
    }),
    normal: [
      // Eight colleagues share one office connection and all start work at nine.
      ...each(60, OFFICE, [["leo", "violet-anchor-52"], ["erin", "jar of honey 8"], ["omar", "north-lantern-3"]]),
      { at: 64, expect: 401, request: attempt("lucy", "quiet river 18", OFFICE) },
      { at: 70, request: attempt("lucy", "quiet river 19", OFFICE) },
      { at: 74, expect: 401, request: attempt("ravi", "Copper-kite-66", OFFICE) },
      { at: 80, request: attempt("ravi", "copper-kite-66", OFFICE) },
      { at: 86, request: attempt("zoe", "old map 27", OFFICE) },
      // One forgetful person at home.
      { at: 200, expect: 401, request: attempt("erin", "jar of honey 6", "198.51.100.71") },
      { at: 212, expect: 401, request: attempt("erin", "jar of honey 7", "198.51.100.71") },
      { at: 226, expect: 401, request: attempt("erin", "jar of money 8", "198.51.100.71") },
      { at: 240, request: attempt("erin", "jar of honey 8", "198.51.100.71") },
      { at: 3640, request: attempt("maya", "sunshine1", "198.51.100.72") },
    ],
    rivals: [
      ...each(3600, "192.0.2.50", LEAKED.map((password) => ["maya", password])),
      // Password spraying: one common password, many accounts.
      ...each(5000, "192.0.2.61", ["leo", "erin", "omar", "lucy", "ravi", "zoe", "tomas"].map((name) => [name, "welcome2026"])),
    ],

    detect: {
      lesson: "No single line here is suspicious, because everyone mistypes a password sometimes. The pattern only appears when you count.",
      hints: [
        "Match lines where result is failure, then turn on counting.",
        "Count per ip, not per name. The second attacker tries one password on many accounts, so no single account sees many failures.",
        "result is failure, at least 5 times from the same ip. Three would accuse the forgetful customer.",
      ],
      solution: {
        match: "all",
        conditions: [{ field: "result", op: "equals", value: "failure" }],
        count: { atLeast: 5, by: "ip" },
      },
    },

    fixes: [
      {
        title: "Say \"Wrong name or password\" instead of \"Wrong password\"",
        handler: function signIn(request, server) {
          const user = server.findUser(request.name);
          const correct = user && user.passwordHash === server.hash(request.password);
          if (!correct) return { status: 401, message: "Wrong name or password." };
          return { status: 200, message: `Welcome, ${user.name}!` };
        },
        why: "A vague message is a good idea, since it doesn't reveal which names exist. But the attacker can still guess forever.",
      },
      {
        title: "Lock an account after 5 wrong passwords",
        handler: function signIn(request, server) {
          const key = `failures for ${request.name}`;
          if (server.countRecent(key, 15 * 60) >= 5) {
            return { status: 429, message: "This account is locked." };
          }
          const user = server.findUser(request.name);
          const correct = user && user.passwordHash === server.hash(request.password);
          if (!correct) {
            server.remember(key);
            return { status: 401, message: "Wrong name or password." };
          }
          return { status: 200, message: `Welcome, ${user.name}!` };
        },
        why: "Now an attacker can lock Maya out on purpose. And spraying one password over many accounts never reaches 5 failures on any of them.",
      },
      {
        title: "Allow 5 sign-ins per 15 minutes from each address",
        handler: function signIn(request, server) {
          const key = `attempts from ${request.ip}`;
          if (server.countRecent(key, 15 * 60) >= 5) {
            return { status: 429, message: "Too many sign-ins. Try again later." };
          }
          server.remember(key);
          const user = server.findUser(request.name);
          const correct = user && user.passwordHash === server.hash(request.password);
          if (!correct) return { status: 401, message: "Wrong name or password." };
          return { status: 200, message: `Welcome, ${user.name}!` };
        },
        why: "Both attackers are stopped, and so is the office. Colleagues share one address, and successful sign-ins should not count against them.",
      },
      {
        title: "Allow 5 wrong passwords per 15 minutes from each address",
        right: true,
        handler: function signIn(request, server) {
          const key = `failures from ${request.ip}`;
          if (server.countRecent(key, 15 * 60) >= 5) {
            return { status: 429, message: "Too many wrong passwords. Try again later." };
          }
          const user = server.findUser(request.name);
          const correct = user && user.passwordHash === server.hash(request.password);
          if (!correct) {
            server.remember(key);
            return { status: 401, message: "Wrong name or password." };
          }
          return { status: 200, message: `Welcome, ${user.name}!` };
        },
        why: "Only failures count, and only against the address causing them. It's a strong first layer, not the whole answer: attackers with many addresses need more, so real sites also refuse leaked passwords and offer a second sign-in step (MFA).",
      },
    ],

    takeaway: "One failure is a typo. Many failures are a pattern. Limit guessing, and never reuse passwords.",
    words: {
      "Brute force": "Trying many passwords until one works.",
      "Password spraying": "Trying one common password on many accounts.",
      "Rate limiting": "Allowing only so many tries in a period of time.",
      "MFA": "Multi-factor authentication: a second proof, such as a code on your phone.",
    },
  });
})((globalThis.Flipside ??= {}));
