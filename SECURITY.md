# Security policy

SPIDER is a defensive security tool: it reviews code you own or are authorized to test. It never sends source code to a cloud service; everything runs against a local Ollama model.

## Reporting a vulnerability in SPIDER itself

Please do not open a public issue for a security problem.

Use GitHub's private reporting: go to the **Security** tab of this repository, then **Report a vulnerability**. That opens a private advisory only the maintainer can see, and it keeps the details out of the public issue tracker until a fix ships.

Useful in a report:

- the SPIDER version or commit you ran
- your OS and Python version
- what the flaw lets an attacker do, and the steps to reproduce it
- any log or report file that shows it

## Scope

In scope: the SPIDER code in this repository, its installers (`install.ps1`, `install.sh`), the prompt and chunking pipeline, and the way reports are written to disk.

Out of scope: vulnerabilities in a model's own output, problems in Ollama or the models it runs, and findings about third-party code you pointed SPIDER at. Those belong to their own projects.

## Using SPIDER responsibly

Only point it at code and systems you own or have written permission to test. Web targets other than localhost ask for that confirmation in the tool itself, and the answer is on you. Findings are model output: verify before you act on them.
