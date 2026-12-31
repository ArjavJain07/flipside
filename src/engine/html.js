// Finds out what a browser would do with some HTML, without ever giving it to the browser.
(function (FL) {
  "use strict";

  const ENTITIES = { lt: "<", gt: ">", amp: "&", quot: '"', apos: "'" };

  function decode(text) {
    return text.replace(/&(?:#x([0-9a-f]+)|#(\d+)|([a-z]+));?/gi, (whole, hex, dec, name) => {
      if (name) return ENTITIES[name.toLowerCase()] ?? whole;
      const code = hex ? parseInt(hex, 16) : Number(dec);
      return code <= 0x10ffff ? String.fromCodePoint(code) : whole;
    });
  }

  // Returns a list of { text } and { tag, attributes, body } pieces.
  function tokenize(html) {
    const pieces = [];
    let text = "";
    let i = 0;
    const flush = () => {
      if (text) pieces.push({ text: decode(text) });
      text = "";
    };
    while (i < html.length) {
      const rest = html.slice(i);
      if (rest.startsWith("<!--")) {
        flush();
        const end = rest.indexOf("-->", 4);
        i += end < 0 ? rest.length : end + 3;
        continue;
      }
      const open = /^<(\/?)([a-z][^\s/>]*)/i.exec(rest);
      if (!open) {
        text += html[i++];
        continue;
      }
      flush();
      i += open[0].length;
      const attributes = {};
      while (i < html.length && html[i] !== ">") {
        const part = html.slice(i);
        const m = /^([^\s/>=][^\s/>=]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>"'][^\s>]*)))?/.exec(part);
        if (m) {
          const name = m[1].toLowerCase();
          if (!Object.hasOwn(attributes, name)) attributes[name] = decode(m[2] ?? m[3] ?? m[4] ?? "");
          i += m[0].length;
        } else {
          i++;
        }
      }
      if (i >= html.length) break; // A tag that never ends is thrown away.
      i++;
      const tag = open[2].toLowerCase();
      const piece = { tag, closing: open[1] === "/", attributes, body: "" };
      if (tag === "script" && !piece.closing) {
        const end = /<\/script[\s/>]/i.exec(html.slice(i));
        piece.body = end ? html.slice(i, i + end.index) : html.slice(i);
        i += piece.body.length;
      }
      pieces.push(piece);
    }
    flush();
    return pieces;
  }

  // Every place where this HTML would make a browser run code.
  function findScripts(html) {
    const found = [];
    for (const { tag, closing, attributes, body } of tokenize(html)) {
      if (!tag || closing) continue;
      if (tag === "script" && (body.trim() || attributes.src)) found.push(body.trim() || `loads ${attributes.src}`);
      for (const [name, value] of Object.entries(attributes)) {
        if (/^on[a-z]+$/.test(name) && value.trim()) found.push(value);
        const isLink = ["href", "src", "action", "formaction", "xlink:href"].includes(name);
        // Browsers ignore control characters and spaces hidden inside "javascript:".
        if (isLink && tag !== "img" && /^javascript:/i.test(value.replace(/[\u0000-\u0020]/g, ""))) found.push(value);
        if (name === "srcdoc" && tag === "iframe") found.push(...findScripts(value));
      }
    }
    return found;
  }

  const textOf = (html) => tokenize(html).map((piece) => piece.text ?? "").join("");

  FL.html = { tokenize, findScripts, textOf };
})((globalThis.Flipside ??= {}));
