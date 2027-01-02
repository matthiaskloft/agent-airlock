# Published versions

A version is one file, the *wheel* (`agent_airlock-1.2.3-py3-none-any.whl`), on this repository's
**Releases** page. GitHub's machines build it from a version tag, once on Linux and once on
Windows, and publish it only if both files are the same byte for byte and you approve.

No version has been published yet. Building and comparing runs on pull requests; the publishing
part has not run on GitHub and is **not tested**.

## Settings on GitHub (once, before the first version)

Do all five **before** you create the first tag. Without number 4 the workflow stops.

### 1. Changes to `main` only through a checked pull request

1. On the repository page: **Settings**, then under "Code, planning, and automation"
   **Rulesets**, **New ruleset**, **New branch ruleset**.
2. **Ruleset name:** `main`. **Enforcement status:** *Active*.
3. **Target branches**, **Add a target**: *Include default branch*.
4. Leave the **Bypass list** empty.
5. Tick these rules:
   - **Restrict deletions**
   - **Block force pushes**
   - **Require a pull request before merging**, with **Required approvals: 0**
   - **Require status checks to pass**, and add these six, each by its exact name:
     - `checks (ubuntu-latest)`
     - `checks (windows-latest)`
     - `product, R writer (ubuntu-latest)`
     - `product, R writer (windows-latest)`
     - `product, podman runner (ubuntu-latest)`
     - `runner host, Linux half for real (ubuntu-latest)`
6. **Create**.

Where this could lock you out:
- **Required approvals must stay 0.** GitHub does not let the author of a pull request approve it,
  and you are the only maintainer. For the same reason, leave "Require review from Code Owners"
  and "Require approval of the most recent reviewable push" unticked.
- **Do not add** checks from `build-wheel`, `wsl-trial`, `wsl-drift` or the benchmark. They run only
  for some changes or only by hand. A required check that never starts stays "Pending", and the
  pull request can never be merged.
- If CI itself is broken (for example, GitHub renames a machine), you can set the ruleset to
  *Disabled* for as long as you need. If you rename a job in `ci.yml`, change the list here too.

### 2. Only you create version tags

1. **Settings**, **Rulesets**, **New ruleset**, **New tag ruleset**.
2. **Ruleset name:** `version tags`. **Enforcement status:** *Active*.
3. **Target tags**, **Add a target**, include by pattern: `v*`.
4. **Bypass list**, **Add bypass**: *Repository admin*, set to *Always allow*.
5. Tick **Restrict creations**, **Restrict updates**, **Restrict deletions** and
   **Block force pushes**.
6. **Create**.

Without the entry in step 4 you could not create a version tag yourself.

### 3. Lock published versions

**Settings**, section **Releases**: tick **Enable release immutability**. It applies only to
versions published afterwards. A locked version's files and tag can no longer be changed; its
title and text still can.

### 4. The environment that waits for your approval

1. **Settings**, **Environments**, **New environment**. Name: `release` (exactly). **Configure
   environment**.
2. Tick **Required reviewers** and add yourself.
3. Leave **Prevent self-review** unticked. Ticked, you could never publish, because you both push
   the tag and approve.
4. Untick **Allow administrators to bypass configured protection rules**.
5. **Save protection rules**.
6. **Deployment branches and tags:** choose *Selected branches and tags*, **Add deployment branch
   or tag rule**, **Ref type:** *Tag*, pattern `v*`, **Add rule**.

### 5. Your account

Use two-factor sign-in (a passkey or a security key if you can).

## Publish a version (you)

1. Choose the number, for example `0.1.0`. It must be the `version` in `pyproject.toml`. To
   change it, change it there, run `uv lock`, and merge that as a pull request.
2. Wait until the checks of `main` are green (**Actions**, `ci`, the newest run on `main`).
3. In your clone, create the tag on the current `main` and send it:

   ```powershell
   git switch main
   ```
   ```powershell
   git pull --ff-only
   ```
   ```powershell
   git tag v0.1.0
   ```
   ```powershell
   git push origin v0.1.0
   ```

4. **Actions**, the run named `release`. When it waits: **Review deployments**, tick `release`,
   **Approve and deploy**. Before you approve, look at the tag and the commit: you are the last
   check.
5. On the **Releases** page the version shows **Immutable**.

If the run stops, nothing is published, with one exception: if only the last step ("The published
release is locked") fails, the release is out but not locked; check setting 3. If a draft was left
over, delete the draft and run the failed job again. A version number that was published once
cannot be used again.

## Compare the file before you start it (user)

Download the wheel from the version's page. Copy the line shown there into PowerShell and press
Enter. It looks like this, with the real value in place of `VALUE`:

```powershell
(Get-FileHash "$HOME\Downloads\agent_airlock-0.1.0-py3-none-any.whl").Hash -eq "VALUE"
```

It must print `True`. If it prints `False`, or an error, do not use the file.

`Get-FileHash` is part of Windows, so the file is not asked to check itself. The same value is in
the file `SHA256SUMS`, and GitHub shows its own value next to each file.

With GitHub's command line program `gh` you can also check GitHub's signed *attestation*, which
says which workflow built the file. This is optional:

```powershell
gh attestation verify "$HOME\Downloads\agent_airlock-0.1.0-py3-none-any.whl" -R matthiaskloft/agent-airlock --signer-workflow matthiaskloft/agent-airlock/.github/workflows/release.yml
```

## Build it yourself

You need `git` and [uv](https://docs.astral.sh/uv/) 0.12.12 (the version the workflow uses; other
versions are not tried). In a fresh clone, with the version's tag:

```powershell
git switch --detach v0.1.0
```
```powershell
uv run --no-project --python 3.13.12 tools/build_wheel.py --out-dir dist
```

It prints the SHA-256, which must be the one on the version's page. `uv` downloads Python
3.13.12 and the build tools listed in `tools/build-constraints.txt`, each checked by its value.
Files you added under `src/` would end up in the wheel, so use a fresh clone.

## What this does not protect against

- **Somebody who takes over the GitHub account, or uses your sign-in,** can publish a false
  version with matching values. That includes any program on your computer that holds your GitHub
  sign-in, such as an agent session: it can change these settings, approve the waiting run, or
  create a release without the workflow. Your approval prevents accidents, nothing more.
  For colleagues, a value that you send them yourself, outside GitHub, helps.
- **The checks of the workflow are part of the tagged code.** Who may create a tag can tag a
  commit whose workflow checks nothing. Only the settings above stand outside the code.
- **A program under your Windows account** can change the file between the comparison and the
  start.
- **A matching value says nothing about the code.** It says that the file is the one that was
  built. Whether the code is safe needs a review (see `SECURITY.md`).
- Both builds take `uv`, Python and the build tools from the same places. Equal files do not show
  that those are sound.
