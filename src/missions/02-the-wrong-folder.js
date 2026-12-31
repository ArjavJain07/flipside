(function (FL) {
  "use strict";

  const PUBLIC = "/srv/site/docs/";
  const FILES = {
    "/srv/site/docs/menu.txt": "Today: tomato soup, bread, apple cake.",
    "/srv/site/docs/hours.txt": "Open 9 to 5, Monday to Saturday.",
    "/srv/site/docs/guides/allergies.txt": "Ask us about nuts, milk and gluten.",
    "/srv/site/docs/whats-new..txt": "New this week: apple cake!",
    "/srv/site/docs-private/payroll.txt": "PRIVATE Ana 3,100 / Lee 2,950 / Priya 3,400",
    "/srv/site/config/settings.txt": "PRIVATE database_password = correct-horse-battery",
  };
  const isPublic = (path) => path.startsWith(PUBLIC);
  const opened = (file) => FL.resolvePath(PUBLIC + file);
  const get = (file, ip = "198.51.100.31") => ({ ip, file });

  FL.addMission({
    id: "the-wrong-folder",
    title: "The wrong folder",
    weakness: "Path traversal",
    reference: { name: "CWE-22", url: "https://cwe.mitre.org/data/definitions/22.html" },
    summary: "Walk out of a public folder and into one you were never meant to see.",
    story: "A small cafe has a page that shows text files from its public folder. You are an ordinary visitor.",
    session: {},

    attack: {
      goal: "Read the file /srv/site/config/settings.txt.",
      app: "Cafe: read a file",
      fields: [{ name: "file", label: "Page address", prefix: "cafe.example/read?file=", value: "menu.txt" }],
      button: "Go",
      hints: [
        "Watch the \"Inside the server\" panel. Your text is glued onto the end of /srv/site/docs/.",
        "In a file path, two dots (..) mean \"go up one folder\". From /srv/site/docs/, one step up is /srv/site/.",
        "Go up one folder, then down into config: ../config/settings.txt",
      ],
      solution: { file: "../config/settings.txt" },
      success: "You walked out of the public folder. The code decided where to start, but let you decide where to finish.",
    },

    createServer: (server) => ({
      files: {
        read(path) {
          const real = FL.resolvePath(path);
          server.trace("File path the code built", path);
          server.trace("File the disk really opened", real);
          return Object.hasOwn(FILES, real) ? FILES[real] : null;
        },
      },
      resolvePath: FL.resolvePath,
    }),
    vulnerable: function readFile(request, server) {
      const path = "/srv/site/docs/" + request.file;
      const text = server.files.read(path);
      if (text === null) return { status: 404, message: "File not found." };
      return { status: 200, message: text };
    },
    goalReached: (request, response) => response.status === 200 && response.message.includes("database_password"),
    compromised: (request, response) => response.status === 200 && response.message.startsWith("PRIVATE"),
    isAttack: ({ request }) => {
      const path = opened(request.file);
      return !isPublic(path) && path + "/" !== PUBLIC;
    },

    fields: {
      ip: "the network address the request came from",
      file: "exactly what the visitor asked for",
      opened_path: "the file the disk really opened",
      status: "200 means it worked, 404 not found",
    },
    log: (request, response) => ({
      ip: request.ip,
      file: request.file,
      opened_path: opened(request.file),
      status: response.status,
    }),
    normal: [
      { at: 30, request: get("menu.txt") },
      { at: 75, request: get("hours.txt", "198.51.100.40") },
      { at: 150, request: get("whats-new..txt") },
      { at: 260, request: get("guides/../menu.txt", "198.51.100.52") },
      { at: 410, request: get("guides/allergies.txt", "198.51.100.40") },
      { at: 500, expect: 404, request: get("menuu.txt", "198.51.100.61") },
    ],
    rivals: [
      { at: 3605, request: get("../../../etc/passwd", "192.0.2.9") },
      { at: 3611, request: get("guides/../../config/settings.txt", "192.0.2.9") },
      { at: 3618, request: get("../docs-private/payroll.txt", "192.0.2.9") },
      { at: 3625, request: get("....//config/settings.txt", "192.0.2.9") },
    ],

    detect: {
      lesson: "You can look at what the visitor typed, or at what the server actually did. One of those is much harder to disguise.",
      hints: [
        "Looking for ../ in the file field also catches an honest link: guides/../menu.txt never leaves the public folder.",
        "Use the opened_path field. Every honest visit ends up inside the same folder.",
        "One condition: opened_path does not start with /srv/site/docs/. Keep the last slash, or the folder docs-private slips through.",
      ],
      solution: {
        match: "all",
        conditions: [{ field: "opened_path", op: "not_starts", value: "/srv/site/docs/" }],
        count: null,
      },
    },

    fixes: [
      {
        title: "Delete every ../ from the request",
        handler: function readFile(request, server) {
          const cleaned = request.file.replaceAll("../", "");
          const text = server.files.read("/srv/site/docs/" + cleaned);
          if (text === null) return { status: 404, message: "File not found." };
          return { status: 200, message: text };
        },
        why: "Take ../ out of ....// and what is left is ../ again. Trying to clean dangerous input is a game the attacker gets to play many times.",
      },
      {
        title: "Refuse requests that start with ..",
        handler: function readFile(request, server) {
          if (request.file.startsWith("..")) return { status: 403, message: "Not allowed." };
          const text = server.files.read("/srv/site/docs/" + request.file);
          if (text === null) return { status: 404, message: "File not found." };
          return { status: 200, message: text };
        },
        why: "Your first attack is blocked, but guides/../../config/ begins innocently and climbs out afterwards. This fix blocks one example instead of the problem.",
      },
      {
        title: "Work out the final path, then check it starts with /srv/site/docs",
        handler: function readFile(request, server) {
          const path = server.resolvePath("/srv/site/docs/" + request.file);
          if (!path.startsWith("/srv/site/docs")) return { status: 403, message: "Not allowed." };
          const text = server.files.read(path);
          if (text === null) return { status: 404, message: "File not found." };
          return { status: 200, message: text };
        },
        why: "So close! /srv/site/docs-private also starts with /srv/site/docs. One missing slash leaks the payroll. Real products have shipped this exact mistake.",
      },
      {
        title: "Work out the final path, then check it is inside /srv/site/docs/",
        right: true,
        handler: function readFile(request, server) {
          const path = server.resolvePath("/srv/site/docs/" + request.file);
          if (!path.startsWith("/srv/site/docs/")) return { status: 403, message: "Not allowed." };
          const text = server.files.read(path);
          if (text === null) return { status: 404, message: "File not found." };
          return { status: 200, message: text };
        },
        why: "First resolve, then check, then open that same path. It doesn't matter how the request was written, only where it ends up.",
      },
    ],

    takeaway: "Check where a path ends up, not what it looks like.",
    words: {
      "Path traversal": "Using .. to climb out of the folder a program meant to keep you in.",
      "Allowlist": "Saying what is permitted and refusing the rest. Usually safer than listing everything bad.",
      "False alarm": "An alert about something harmless. Too many and people stop reading alerts.",
    },
  });
})((globalThis.Flipside ??= {}));
