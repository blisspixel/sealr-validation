# Repository instructions

The only permitted author and public attribution identity is Nick Seal
<32712898+blisspixel@users.noreply.github.com>, GitHub username blisspixel.
Do not add Codex, Claude, Anthropic, OpenAI, ChatGPT, Copilot, other assistant,
model, vendor, tool, or coauthor credits anywhere in public repository content.
This includes commit messages, PR titles and bodies, release notes, annotated tag
messages, documentation, README files, images, and UI text. Do not add attribution
trailers, signatures, footers, badges, or negative disclaimers such as "not by"
that name these tools. Do not add Co-Authored-By or similar trailers.
Do not use emojis or em dashes. Keep documentation current and tidy.
Preserve third-party copyright, license, NOTICE, and other legal attribution.
These rules never authorize removing or rewriting required legal notices.
Instruction files may name the prohibited credits to define this policy.

Enable the local commit guard in both sealr and sealr-validation checkouts with
`git config core.hooksPath .githooks`. The hook must have its executable Git mode.
Run `python scripts/verify_attribution.py --ci` before publication. Check prepared
PR, release, or tag text with
`python scripts/verify_attribution.py --text-file <path>`.
Apply these checks automatically without waiting for human approval.

## Picking up work

Fetch the remote branches and tags before starting. Check `git status -sb`,
`git worktree list`, `git branch -avv`, open pull requests and the checks on
the current main commit. Compare local commits and merged pull requests
before starting another branch. Preserve unfinished edits and record any
remaining checks in the pull request.

Keep scratch output outside the checkout or in ignored build directories.
After the checks pass, confirm the merged revision on main and remove only
branches whose work is accounted for. Never force a cleanup or discard a
local change to make a checkout appear clean.
