# AppSec Drills

A single-file, offline practice trainer for the kind of work an application security
interview or assessment asks for: writing small Bash and Python scripts against log
and scan data, and reviewing code for vulnerabilities in Python, Bash, Java and
JavaScript.

Everything lives in [appsec_drills.py](appsec_drills.py). There is nothing to install
and nothing to configure — the script generates its own practice data, runs your
answers for real, and tracks your progress.

```bash
python3 appsec_drills.py
```

## What it is

54 drills in two halves.

**Drills 1–23 — build a script.** You get a short lesson (the exact commands or
methods you need, what each one returns, a peek at the data, and the task), then you
fill in the blanks in the solution one piece at a time. Each blank is checked by
actually running the code, so an answer that differs from the reference but still
works is accepted. After each blank you get the reasoning for why it is done that
way. When the blanks feel easy, you can write the same drill from scratch in your
own editor and have the checker run it.

**Drills 24–54 — secure code review.** Five steps per drill:

1. **Spot it** — which line is the problem?
2. **Name it** — what kind of vulnerability (a name or a CWE number)?
3. **See it** — the attack runs live against the vulnerable code, in front of you.
4. **Fix it** — fill in the blanks of the fix.
5. **Prove it** — the same attacks run again, this time against *your* fix.

The same bugs appear in all three languages (Python/Bash, Java, Node), so doing one
vulnerability in each is a good way to see what changes and what does not.

## Requirements

- **Python 3.8+** and **bash** — both ship with macOS, and that is all drills 1–34 need.
- **jq** — only for drill 17.
- **A JDK** (`javac` on your PATH) — only for the Java drills, 35–44.
- **Node.js** — only for the JavaScript drills, 45–54.

Anything missing is skipped with an install hint rather than failing.

## Using it

Run with no arguments for the interactive menu: pick a drill number, `n` for the
first one you have not done, `?` for help, `q` to quit.

Inside a build drill (1–23): `Enter` to fill in the blanks, `w` to write it from
scratch, `c` to check what you wrote, `h` for a hint, `s` for the reference answer,
`r` to reprint the lesson, `n` for the next drill, `m` for the menu. Inside a review
drill (24–54): `Enter` to start over, `s` for the reference fix, `n` for the next
drill, `m` for the menu.

While filling in blanks: `?` for a hint, `!` to reveal the answer, `q` to stop.

Or drive it from the command line:

| Command | What it does |
| --- | --- |
| `python3 appsec_drills.py list` | List every drill and your progress |
| `python3 appsec_drills.py next` | Start the first drill you have not finished |
| `python3 appsec_drills.py show 6` | Show the lesson for drill 6 |
| `python3 appsec_drills.py blanks 6` | Fill in the blanks for drill 6 (also `fill 6`) |
| `python3 appsec_drills.py write 6` | Create a starter file to write drill 6 from scratch |
| `python3 appsec_drills.py check 6` | Run and check the file you wrote for drill 6 |
| `python3 appsec_drills.py hint 6` | Show the hint |
| `python3 appsec_drills.py solution 6` | Show the reference answer |
| `python3 appsec_drills.py where` | Print where the data and your files live |
| `python3 appsec_drills.py reset-data` | Rebuild the practice data files |
| `python3 appsec_drills.py selftest` | Run every reference answer and fix on this machine |

Set `NO_COLOR=1` to turn off the ANSI colors.

## Drill catalog

| Level | Theme | Drills |
| --- | --- | --- |
| 1 | Warmups | 1–3 |
| 2 | Fields and counting | 4–7 |
| 3 | Regex and pattern hunting | 8–12 |
| 4 | Loops and control flow | 13–14 |
| 5 | Sets, CSV and JSON | 15–18 |
| 6 | Real scripts | 19–23 |
| 7 | Secure code review (Python and Bash) | 24–34 |
| 8 | Secure code review (Java) | 35–44 |
| 9 | Secure code review (JavaScript, Node) | 45–54 |

Scripting drills work over a generated web access log, SSH auth log, multi-file log
directory, incident notes, a small repo with leaked secrets, CSV inventories, a
scanner JSON report and a dependency manifest — counting requests, breaking down
status codes, finding the noisiest IPs and SSH brute-forcers, hunting traversal
probes and AWS keys, checking port policy, building a secrets scanner and a
vulnerable-dependency check, then a real script with arguments, usage and defaults.

Review drills cover hardcoded secrets (CWE-798), SQL injection (CWE-89), reflected
XSS (CWE-79), command injection (CWE-78), IDOR (CWE-639), path traversal (CWE-22),
insecure deserialization (CWE-502), weak password hashing (CWE-916), broken CSRF
protection (CWE-352), SSRF allowlist bypass (CWE-918), and — in Node — prototype
pollution (CWE-1321).

## Where things live

Everything the script creates sits in `appsec_drills_workspace/`, next to the script:

- `data/` — the generated practice files. Built deterministically from a fixed seed,
  so everyone sees the same numbers. Safe to delete: `reset-data` rebuilds it.
- `work/` — the starter files you write drills into, named like
  `06_top_ips.sh`. Never touched by `reset-data`.
- `progress.json` — which drills you have filled in, which you have written from
  scratch, and your first-try scores.

Scripts run with the data folder as their working directory, so files are opened by
plain name (`auth.log`). To poke at the data by hand, `cd` into `data/` and start
`bash` first — Bash drills always run under `bash`, even if your shell is zsh or fish.

## A note on the vulnerable code

The review drills contain deliberately insecure code, fake credentials and working
exploit demos. They run locally in a temp directory against fake in-memory data, and
exist to be read, broken and fixed. Do not copy any of the "before" snippets into
real software.
