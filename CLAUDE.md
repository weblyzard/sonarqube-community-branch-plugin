# CLAUDE.md

This is webLyzard’s fork of [mc1arke/sonarqube-community-branch-plugin](https://github.com/mc1arke/sonarqube-community-branch-plugin). Upstream owns the code; we only patch it.

- Remotes: `origin` is the webLyzard fork, `upstream` is mc1arke. Never push to `upstream`.
- Fork work lives on `weblyzard/<plugin-version>` branches. `master` only mirrors upstream; never commit fork changes there.
- Version is the upstream version plus `+weblyzard.N` (see `gradle.properties`).
- Keep patches small and in upstream’s style so future upstream merges stay easy.
- Base PRs for upstream on `upstream/master`, never on a fork branch – otherwise `.vscode/` and this file leak into them.
- `.devcontainer/` is a separate internal repository cloned into the checkout and excluded via `.git/info/exclude`; never commit it here.
- When merging upstream, resolve every conflict deliberately: taking upstream wholesale once silently dropped all fork features.
- In the devcontainer, `.git` is read-only and git remotes are unreachable by design (firewall): commits, fetch, push and PRs happen on the host. The personal CLAUDE.md is mounted read-only – put personal learnings into `CLAUDE.local.md`.
