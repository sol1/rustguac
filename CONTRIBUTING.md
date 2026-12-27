# Contributing to rustguac

Thanks for helping. Bug reports, fixes, features and translations are all welcome.

## Issues and proposals

- Check current `main` first. The code moves quickly, and the bug may already be fixed.
- For anything large (a new feature, a refactor across pages, a new config section), open an issue with the design first and agree the plan before writing the code.
- Report vulnerabilities privately through a GitHub security advisory (see [SECURITY.md](SECURITY.md)), not in a public issue.

## Pull requests

- One change per pull request. Don't reformat, rename or tidy code the change doesn't need.
- Before you open it, these must pass:

  ```bash
  cargo fmt --check
  cargo clippy --all-targets -- -D warnings
  cargo test
  for t in tests/*.mjs; do node "$t"; done
  ```

- Where the change touches a connection, run it against a real target and say what you tried.
- New config keys, API fields and entry fields go in the docs (`docs/`) in the same pull request.
- We squash-merge and may rewrite the commit message when we do.

## Writing

- Commit subjects are `area: what changed`, for example `guacd: send the browser's time zone`. The body says why, in a few plain sentences.
- Pull request descriptions cover the problem, the fix and how you tested it. Don't restate the diff file by file.
- No em-dashes. No filler such as "comprehensive", "robust", "seamless" or "this PR aims to". No emoji headings.
- Keep code comments short. Explain what the code can't say for itself, not what the next line does.

## Using AI tools

AI-assisted contributions are welcome, on these terms:

- **You are responsible for what you submit.** Read and understand every line before you open the pull request. In review, "the tool wrote it" is not an answer.
- **Check what the tool tells you against the code.** API fields, config keys, guacd parameter names and file paths must exist on current `main`. Check facts about other projects too, Apache Guacamole included, before you write them down.
- **No AI attribution.** No `Co-Authored-By` trailers naming an AI tool or bot, and no "Generated with ..." footers or links in commits, pull requests or comments. You are the author; commit under your own name.
- **The writing rules above apply in full.** Clean up generated prose before you push.
- **Never paste secrets,** real credentials, customer data, or internal hostnames and IPs into an AI tool, a test fixture or an example.
- **A vulnerability found with an AI tool** needs a reproduction you have run yourself before you report it.

A pull request that ignores these rules may be closed, or we'll ask you to clean it up first.
