# Flipside

**Attack it. Catch yourself. Fix it.**

Flipside is a browser game that teaches cyber security to complete beginners. You break into a small pretend app, then switch sides: your own attack is now in the server's log, and you have to write a rule that catches it. Finally you choose a code fix, and Flipside replays your attack against it.

Many beginner resources teach attacking, detecting and fixing separately. Here they are three views of the same thing you just did.

## Play

Download this repository and open `index.html` in a browser. There is nothing to install.

If you have Node.js 22 or newer, you can also run `npm start` and visit http://localhost:4173.

## Missions

| # | Mission | You learn about |
|---|---------|-----------------|
| 1 | Someone else's invoice | Broken access control ([CWE-639](https://cwe.mitre.org/data/definitions/639.html)) |
| 2 | The wrong folder | Path traversal ([CWE-22](https://cwe.mitre.org/data/definitions/22.html)) |
| 3 | The name that is code | SQL injection ([CWE-89](https://cwe.mitre.org/data/definitions/89.html)) |
| 4 | The same ten passwords | Password guessing ([CWE-307](https://cwe.mitre.org/data/definitions/307.html)) |
| 5 | The comment that runs | Cross-site scripting ([CWE-79](https://cwe.mitre.org/data/definitions/79.html)) |

Each mission has four stages:

1. **Attack.** You see the vulnerable code and what your input does inside the server.
2. **Detect.** You write a rule. It is judged on your attack, on other attackers who do it differently, and on honest visitors who look a little suspicious.
3. **Fix.** Four fixes are suggested, and three are common mistakes. All the traffic is replayed against the one you choose.
4. **Report.** You get the key words, your rule in [Sigma](https://sigmahq.io) format, and an incident report to download.

## The answers are not scripted

- SQL injection works because Flipside contains a small SQL engine that really parses your query.
- Whether a comment is dangerous is decided by an HTML reader that looks for code a browser would run.
- The code on screen is read from the function that is running.

So your own creative attacks work too, not only the one in the hints.

## Safety

Every server, user and password is made up. Flipside runs entirely in your browser, makes no network requests of its own, and never runs the scripts you type. It saves only the names of the missions you finished, in your browser.

The techniques are real. Use them only on systems you own or have written permission to test.

The simulations are simplified. For example, `toyHash` is not a safe way to store passwords, and the Sigma rules use Flipside's own field names, so they need adapting before use in a real security tool.

## Contribute

New missions are very welcome, and a mission is a single file. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
