(function (FL) {
  "use strict";

  const INVOICES = [
    { id: "1041", owner: "sam", text: "Sam: 2 desk lamps, 48.00" },
    { id: "1042", owner: "sam", text: "Sam: office chair, 129.00" },
    { id: "1043", owner: "pat", text: "Pat: engagement ring, 2,400.00 (please keep this a surprise!)" },
    { id: "1044", owner: "lee", text: "Lee: standing desk, 310.00" },
    { id: "1045", owner: "ana", text: "Ana: medical equipment, 890.00" },
  ];
  const ownerOf = (id) => INVOICES.find((i) => i.id === id)?.owner;
  const view = (user, id, extra) => ({ ip: "198.51.100.20", user, role: "customer", id, cameFrom: "/my-invoices", ...extra });

  FL.addMission({
    id: "someone-elses-invoice",
    title: "Someone else's invoice",
    weakness: "Broken access control",
    reference: { name: "CWE-639", url: "https://cwe.mitre.org/data/definitions/639.html" },
    summary: "Change one number in an address and see what a shop forgot to check.",
    story: "You are Sam, a customer of a furniture shop. You are signed in and looking at your own invoice.",
    session: { user: "sam", role: "customer", cameFrom: "address bar" },

    attack: {
      goal: "Open an invoice that belongs to someone else.",
      app: "Furniture shop: invoice",
      fields: [{ name: "id", label: "Page address", prefix: "shop.example/invoice?id=", value: "1042" }],
      button: "Go",
      hints: [
        "Your invoice is number 1042. What do you think the shop called the next customer's invoice?",
        "You don't need any special tool. The number is part of the page address, and you can edit it.",
        "Change 1042 to 1043 and press Go.",
      ],
      solution: { id: "1043" },
      success: "You read a private invoice without breaking a password. The server checked that the invoice exists, but never asked whether it is yours.",
    },

    createServer: () => ({ findInvoice: (id) => INVOICES.find((invoice) => invoice.id === id) }),
    vulnerable: function showInvoice(request, server) {
      const invoice = server.findInvoice(request.id);
      if (!invoice) return { status: 404, message: "No such invoice." };
      return { status: 200, message: invoice.text };
    },
    goalReached: (request, response) => response.status === 200 && ownerOf(request.id) !== request.user,
    compromised: (request, response) =>
      response.status === 200 && ownerOf(request.id) !== request.user && request.role !== "staff",
    isAttack: ({ request }) => ownerOf(request.id) !== undefined && ownerOf(request.id) !== request.user,

    fields: {
      ip: "the network address the request came from",
      user: "who was signed in",
      role: "customer or staff",
      invoice: "the invoice number asked for",
      owner: "who that invoice belongs to",
      came_from: "the page the visitor says they were on before",
      status: "200 means it worked, 403 refused, 404 not found",
    },
    log: (request, response) => ({
      ip: request.ip,
      user: request.user,
      role: request.role,
      invoice: request.id,
      owner: ownerOf(request.id) ?? "none",
      came_from: request.cameFrom,
      status: response.status,
    }),
    normal: [
      { at: 40, request: view("pat", "1043") },
      { at: 95, request: view("lee", "1044", { cameFrom: "address bar" }) },
      { at: 180, request: view("priya", "1044", { role: "staff", cameFrom: "/support" }) },
      { at: 290, request: view("sam", "1041", { ip: "203.0.113.66" }) },
      { at: 460, request: view("ana", "1045") },
      { at: 520, request: view("priya", "1045", { role: "staff", cameFrom: "/support" }) },
    ],
    rivals: [
      { at: 3610, request: view("lee", "1043", { ip: "192.0.2.14", cameFrom: "address bar" }) },
      { at: 3650, request: view("lee", "1045", { ip: "192.0.2.14" }) },
      { at: 4020, request: view("pat", "1041", { ip: "192.0.2.77" }) },
    ],

    detect: {
      lesson: "The attack looks like an ordinary page view: no strange characters, no error. What gives it away is who asked for whose invoice.",
      hints: [
        "Compare two fields on the same line. Writing {user} as the value means \"whatever is in this line's user field\".",
        "Priya works in support and is supposed to open other people's invoices. Your rule needs a second condition so it leaves staff alone.",
        "Match all of: owner is not {user}, and role is not staff.",
      ],
      solution: {
        match: "all",
        conditions: [
          { field: "owner", op: "not_equals", value: "{user}" },
          { field: "role", op: "not_equals", value: "staff" },
        ],
        count: null,
      },
    },

    fixes: [
      {
        title: "Make sure the visitor is signed in",
        handler: function showInvoice(request, server) {
          if (!request.user) return { status: 401, message: "Please sign in." };
          const invoice = server.findInvoice(request.id);
          if (!invoice) return { status: 404, message: "No such invoice." };
          return { status: 200, message: invoice.text };
        },
        why: "You were signed in when you attacked. Signing in proves who you are (authentication). It does not decide what you may see (authorization).",
      },
      {
        title: "Only accept clicks from the \"My invoices\" page",
        handler: function showInvoice(request, server) {
          if (request.role !== "staff" && request.cameFrom !== "/my-invoices") {
            return { status: 403, message: "Please use the menu." };
          }
          const invoice = server.findInvoice(request.id);
          if (!invoice) return { status: 404, message: "No such invoice." };
          return { status: 200, message: invoice.text };
        },
        why: "The \"came from\" value is sent by the visitor's browser, so an attacker can write anything there. It also blocks honest people who use a bookmark.",
      },
      {
        title: "Only show an invoice to its owner",
        handler: function showInvoice(request, server) {
          const invoice = server.findInvoice(request.id);
          if (!invoice) return { status: 404, message: "No such invoice." };
          if (invoice.owner !== request.user) {
            return { status: 403, message: "This invoice is not yours." };
          }
          return { status: 200, message: invoice.text };
        },
        why: "This stops every attacker, but now the support team can't do its job. A fix that breaks the business usually gets switched off.",
      },
      {
        title: "Show it to its owner or to support staff",
        right: true,
        handler: function showInvoice(request, server) {
          const invoice = server.findInvoice(request.id);
          if (!invoice) return { status: 404, message: "No such invoice." };
          const allowed = invoice.owner === request.user || request.role === "staff";
          if (!allowed) return { status: 403, message: "This invoice is not yours." };
          return { status: 200, message: invoice.text };
        },
        why: "The server checks permission for this exact invoice on every request, using facts it knows itself instead of facts the visitor sent.",
      },
    ],

    takeaway: "Every time code loads something by its id, ask: is this person allowed to have this one?",
    words: {
      "Authentication": "Proving who you are, for example with a password.",
      "Authorization": "Deciding what you are allowed to do once we know who you are.",
      "IDOR": "Insecure direct object reference: the weakness you just used. An id in the request is trusted without a permission check.",
    },
  });
})((globalThis.Flipside ??= {}));
