(function (FL) {
  "use strict";

  const PASSWORDS = {
    nina: "Tulip-Rocket-41",
    "sean o'brien": "green kettle 9",
    victoria: "paper-moon-77",
    marcus: "seven tiny boats",
  };
  const ROLES = { nina: "admin", "sean o'brien": "customer", victoria: "customer", marcus: "customer" };
  const signIn = (name, password, ip = "198.51.100.12") => ({ ip, name, password });

  const queryFor = (name) => `SELECT * FROM users WHERE name = '${name}' AND password_hash = 'x'`;
  const shapeOf = (sql) => FL.sql.tokenize(sql).map((t) => t.type).join(" ");
  const EXPECTED_SHAPE = shapeOf(queryFor("someone"));

  FL.addMission({
    id: "the-name-that-is-code",
    title: "The name that is code",
    weakness: "SQL injection",
    reference: { name: "CWE-89", url: "https://cwe.mitre.org/data/definitions/89.html" },
    summary: "Sign in without a password by making the database misread your name.",
    story: "A library has a sign-in form. You know the administrator is called nina. You don't know the password.",
    session: {},

    attack: {
      goal: "Sign in as any user without knowing their password.",
      app: "Library: sign in",
      fields: [
        { name: "name", label: "Name", value: "nina" },
        { name: "password", label: "Password", value: "guess" },
      ],
      button: "Sign in",
      hints: [
        "Type a single quote (') after nina and look at \"Inside the server\". Your quote ends the name early, so the database reads the rest as part of its instructions.",
        "In SQL, two dashes (--) mean \"ignore the rest of this line\". The rest of this line is the password check.",
        "Use this name, with any password: nina'--",
      ],
      solution: { name: "nina'--", password: "anything" },
      success: "The database never saw a password check. Your name was pasted into the query, so part of your name became an instruction.",
    },

    createServer: (server) => {
      const users = Object.keys(PASSWORDS).map((name) => ({
        name, role: ROLES[name], password_hash: FL.toyHash(PASSWORDS[name]),
      }));
      return {
        db: {
          query(sql, params) {
            server.trace("Query sent to the database", sql);
            if (params) server.trace("Values sent separately", params.map((p) => JSON.stringify(p)).join(", "));
            const rows = FL.sql.query({ users }, sql, params);
            server.trace("Rows that came back", String(rows.length));
            return rows;
          },
        },
      };
    },
    vulnerable: function signIn(request, server) {
      const hash = server.hash(request.password);
      const users = server.db.query(
        `SELECT * FROM users WHERE name = '${request.name}' AND password_hash = '${hash}'`
      );
      if (users.length === 0) return { status: 401, message: "Wrong name or password." };
      return { status: 200, user: users[0].name, message: `Welcome back, ${users[0].name}!` };
    },
    goalReached: (request, response) => response.status === 200 && PASSWORDS[response.user] !== request.password,
    compromised: (request, response) => response.status === 200 && PASSWORDS[response.user] !== request.password,
    works: (request, response) => response.status !== 200 || response.user === request.name,
    // It is an attack when the name changed the structure of a query that still makes sense.
    isAttack: ({ request }) => {
      try {
        FL.sql.parse(queryFor(request.name));
        return shapeOf(queryFor(request.name)) !== EXPECTED_SHAPE;
      } catch {
        return false;
      }
    },

    fields: {
      ip: "the network address the request came from",
      name: "what was typed into the name box",
      status: "200 signed in, 401 refused, 500 the server crashed",
    },
    log: (request, response) => ({ ip: request.ip, name: request.name, status: response.status }),
    normal: [
      { at: 25, request: signIn("victoria", "paper-moon-77") },
      { at: 110, request: signIn("sean o'brien", "green kettle 9", "198.51.100.18") },
      { at: 205, expect: 401, request: signIn("marcus", "seven tiny boat", "198.51.100.25") },
      { at: 214, request: signIn("marcus", "seven tiny boats", "198.51.100.25") },
      { at: 480, request: signIn("nina", "Tulip-Rocket-41", "198.51.100.5") },
    ],
    rivals: [
      { at: 3600, request: signIn("nina'--", "x", "192.0.2.33") },
      { at: 3609, request: signIn("nina' OR 'a'='b", "x", "192.0.2.33") },
      { at: 3622, request: signIn("nobody' or role = 'admin' --", "x", "192.0.2.80") },
      { at: 3640, request: signIn("x' UNION SELECT name, role, password_hash FROM users --", "x", "192.0.2.80") },
    ],

    detect: {
      lesson: "The attacks share a pattern, but so does one honest customer. Look closely at the line with status 500.",
      hints: [
        "A lone quote is not proof of an attack: Sean O'Brien has one in his name. (The vulnerable code crashes on him, too.)",
        "What follows the quote matters. Your attack used '-- and others use ' OR or ' UNION. Use \"contains any of\" to list several patterns.",
        "One condition: name contains any of: --, ' or, ' union. If your own attack was more creative, add a pattern for it.",
      ],
      solution: {
        match: "all",
        conditions: [{ field: "name", op: "any_of", value: "--, ' or, ' union" }],
        count: null,
      },
    },

    fixes: [
      {
        title: "Hide the database error message",
        handler: function signIn(request, server) {
          const hash = server.hash(request.password);
          let users = [];
          try {
            users = server.db.query(
              `SELECT * FROM users WHERE name = '${request.name}' AND password_hash = '${hash}'`
            );
          } catch {
            return { status: 500, message: "Something went wrong." };
          }
          if (users.length === 0) return { status: 401, message: "Wrong name or password." };
          return { status: 200, user: users[0].name, message: `Welcome back, ${users[0].name}!` };
        },
        why: "Hiding errors is a good habit because errors give attackers clues. But the hole is still there: the attack never needed the error.",
      },
      {
        title: "Remove every quote from the name",
        handler: function signIn(request, server) {
          const name = request.name.replaceAll("'", "");
          const hash = server.hash(request.password);
          const users = server.db.query(
            `SELECT * FROM users WHERE name = '${name}' AND password_hash = '${hash}'`
          );
          if (users.length === 0) return { status: 401, message: "Wrong name or password." };
          return { status: 200, user: users[0].name, message: `Welcome back, ${users[0].name}!` };
        },
        why: "These attacks stop, but Sean O'Brien can never sign in. Changing people's data to make code safe is a sign the code is wrong.",
      },
      {
        title: "Block names containing OR, UNION, SELECT or --",
        handler: function signIn(request, server) {
          if (/or|union|select|--/i.test(request.name)) {
            return { status: 403, message: "Forbidden word in name." };
          }
          const hash = server.hash(request.password);
          const users = server.db.query(
            `SELECT * FROM users WHERE name = '${request.name}' AND password_hash = '${hash}'`
          );
          if (users.length === 0) return { status: 401, message: "Wrong name or password." };
          return { status: 200, user: users[0].name, message: `Welcome back, ${users[0].name}!` };
        },
        why: "Look at the name victORia. Word lists block honest people, and Sean's name still crashes the query.",
      },
      {
        title: "Send the query and the values separately",
        right: true,
        handler: function signIn(request, server) {
          const hash = server.hash(request.password);
          const users = server.db.query(
            "SELECT * FROM users WHERE name = ? AND password_hash = ?",
            [request.name, hash]
          );
          if (users.length === 0) return { status: 401, message: "Wrong name or password." };
          return { status: 200, user: users[0].name, message: `Welcome back, ${users[0].name}!` };
        },
        why: "This is a parameterized query. The database reads the instructions first and treats the values as plain data, so no name can become code. It fixed Sean's sign-in, too.",
      },
    ],

    takeaway: "Never build instructions by gluing in text from a stranger. Send data as data.",
    words: {
      "SQL": "The language many programs use to ask a database questions.",
      "Injection": "Input that gets read as instructions instead of data.",
      "Parameterized query": "A query with ? placeholders whose values are sent separately. Also called a prepared statement.",
    },
  });
})((globalThis.Flipside ??= {}));
