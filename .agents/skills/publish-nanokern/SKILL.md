---
name: publish-nanokern
description: Prepare, publish, verify or resume a Nanokern Apple silicon release on GitHub and the tjorvi Homebrew tap using the repository Justfile.
---

Work from the repository root on Apple silicon. Use mise for project tools.
Publish only when the user requests it. For a readiness check, stop after preflight.

1. Inspect `git status -sb`, the latest GitHub release, and changes since its tag. Preserve unrelated edits. Use the requested version or the next patch for an unspecified new release.
2. Ensure main matches origin/main and build inputs are clean. Run `mise exec -- just setup-agents` if the agent image is missing. Run `mise exec -- just release-check vX.Y.Z`.
3. Write plain text notes under build/ with a short title on line one, a blank line and a Markdown body describing user-visible changes and upgrade instructions.
4. Run `mise exec -- just publish vX.Y.Z build/notes.md`. This bumps versions, tests the relocated package, commits, pushes main and the tag together, verifies GitHub asset digests, publishes the draft and updates Homebrew.
5. Check the public release URL, main and tag commit, and formula verification. Report these and any remaining local changes.

If interrupted, inspect git refs, the GitHub draft or release, the tap and build/dist/vX.Y.Z/release.json. When saved state exists and matches, use `mise exec -- just publish-resume vX.Y.Z` from the release commit. Preserve the saved artifacts. Never force a ref, replace an asset or overwrite a concurrent tap update. If no saved state exists, check for a local release commit before retrying.
