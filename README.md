# AppSec Drills

Offline practice for application security scripting and code review. One file, no
install: [appsec_drills.py](appsec_drills.py) generates its own practice data, runs
your answers for real, and tracks your progress.

![Alt text](./intro.png)

```bash
python3 appsec_drills.py
```

## What it is

54 drills in two halves.

**1–23, build a script.** A short lesson first — the commands or methods you need, a
peek at the data, the task — then you fill in the solution a blank at a time, with
the reasoning after each one. The checker runs your code, so any answer that works is
accepted, not just mine. Once the blanks feel easy, write the same drill from scratch
and have it checked.

**24–54, secure code review.** Spot the bad line, name the vulnerability, watch the
attack run against it, fill in the fix, then watch the same attacks run against your
fix. The same bugs appear in Python/Bash, Java and Node, so doing one in each shows
what changes and what does not.

## Requirements

Python 3.8+ and bash cover drills 1–34. Beyond that: `jq` for drill 17, a JDK for the
Java drills, Node.js for the JavaScript ones. Anything missing is skipped with an
install hint.

## Using it

- Build drills: `Enter` blanks, `w` write from scratch, `c` check, `h` hint,
  `s` solution, `r` reprint, `n` next, `m` menu.
- Review drills: `Enter` start over, `s` the fix, `n` next, `m` menu.
- While filling blanks: `?` hint, `!` answer, `q` stop.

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

The scripting drills work over access and auth logs, incident notes, a small repo
with leaked secrets, CSV inventories, a scanner report and a dependency manifest.
The review drills cover hardcoded secrets, SQL injection, XSS, command injection,
IDOR, path traversal, insecure deserialization, weak password hashing, broken CSRF
protection, SSRF allowlist bypass, and prototype pollution in Node.

## Where things live

Everything sits in `appsec_drills_workspace/`, next to the script:

- `data/` — the generated practice files. Same numbers for everyone, from a fixed
  seed, and `python3 appsec_drills.py reset-data` rebuilds them.
- `work/` — the files you write drills into.
- `progress.json` — what you have finished and your first-try scores.

Scripts run inside `data/`, so they open files by plain name (`auth.log`), and Bash
drills always run under `bash` even if your shell is zsh or fish.
