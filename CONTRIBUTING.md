# Contributing to Flipside

Thank you for helping beginners learn. Fixing a confusing sentence is as useful as writing code.

## Set up

You need Node.js 22 or newer. There are no packages to install.

```
npm start    # play at http://localhost:4173
npm test     # check the engine and every mission
```

## How the code is organised

| Path | What it does |
|------|--------------|
| `src/missions/` | One file per mission: story, vulnerable code, traffic, hints and fixes |
| `src/engine/game.js` | Plays requests against a simulated server and judges rules and fixes |
| `src/engine/rules.js` | Runs detection rules and exports them as Sigma |
| `src/engine/sql.js`, `html.js` | The small SQL engine and HTML reader |
| `src/ui.js`, `src/style.css` | The interface |
| `test/` | Tests, including a set that every mission must pass |

## Add a mission

1. Copy `src/missions/02-the-wrong-folder.js`, the simplest one to read, and give the copy a new number, name and `id`.
2. Add a `<script>` line for it in `index.html`.
3. Replace the contents. The main parts are:

| Part | Purpose |
|------|---------|
| `attack` | Goal, form fields, three hints (the last one is the answer) and the solution |
| `vulnerable(request, server)` | The code with the hole. Learners read it, so keep it short |
| `goalReached`, `compromised` | Did this response give the attacker what they wanted? |
| `isAttack(entry)` | What the request really did, not what it looked like |
| `log`, `fields` | What the server writes down, and what each field means |
| `normal` | Honest visitors. `expect` is their status if it isn't 200 |
| `rivals` | Other attackers who do the same thing differently |
| `detect` | The lesson, three hints and a rule that works |
| `fixes` | Four fixes, exactly one marked `right: true`, each with a `why` |

4. Run `npm test`. It checks that your solution works, your rule catches everything without false alarms, and only the right fix survives.

## What makes a good mission

- **One idea.** If you need two paragraphs to explain the weakness, split it.
- **An honest visitor who looks suspicious**, such as Sean O'Brien and his apostrophe. This is where learners discover false alarms.
- **Wrong fixes that people really ship.** Each should fail for a reason worth remembering.
- **Plain words.** Explain a technical term the first time it appears.

## Rules

- Everything stays simulated. No real targets, no network requests, no working malware.
- Use reserved example addresses (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`) and `.example` domains.
- Show anything a learner types as text. Never pass it to `innerHTML`.
- Don't add dependencies. Opening `index.html` directly has to keep working.
