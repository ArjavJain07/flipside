"use strict";
// Loads exactly the scripts index.html loads, except the user interface.
const fs = require("node:fs");
const path = require("node:path");

const root = path.join(__dirname, "..");
const html = fs.readFileSync(path.join(root, "index.html"), "utf8");
const scripts = [...html.matchAll(/<script src="([^"]+)"/g)].map((m) => m[1]);
for (const script of scripts) if (!script.endsWith("/ui.js")) require(path.join(root, script));

module.exports = { FL: globalThis.Flipside, scripts, root };
