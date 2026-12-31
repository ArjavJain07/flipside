"use strict";
// Optional local server, reachable only from this computer. You can also just open index.html.
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");

const PORT = Number(process.env.PORT) || 4173;
const TYPES = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css" };

http.createServer((req, res) => {
  let file;
  try {
    const { pathname } = new URL(req.url, "http://localhost");
    file = path.join(__dirname, pathname === "/" ? "index.html" : decodeURIComponent(pathname));
  } catch {
    return res.writeHead(400).end("Bad request");
  }
  // Mission 2 in practice: resolve first, then check the result against an allowlist.
  const allowed = file === path.join(__dirname, "index.html") || file.startsWith(path.join(__dirname, "src") + path.sep);
  const type = TYPES[path.extname(file)];
  if (!allowed || !type) return res.writeHead(404).end("Not found");
  fs.readFile(file, (error, data) => {
    if (error) return res.writeHead(404).end("Not found");
    res.writeHead(200, { "Content-Type": `${type}; charset=utf-8`, "Cache-Control": "no-store" }).end(data);
  });
}).listen(PORT, "127.0.0.1", () => console.log(`Flipside is running at http://localhost:${PORT}`));
