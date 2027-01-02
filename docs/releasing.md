# Published versions

A version is one file, the *wheel* (`agent_airlock-1.2.3-py3-none-any.whl`), on this repository's
**Releases** page. GitHub's machines build it from a version tag, once on Linux and once on
Windows, and publish it only if both files are the same byte for byte and you approve.

Words used here: a **tag** is a fixed name for one state of the code, such as `v0.1.0`. A
**release** is the page with a version's files; a **draft** is a release that is not public yet.
The **value** of a file is its SHA-256, 64 letters and digits that change if the file changes.

No version has been published yet. Building and comparing runs on pull requests; the publishing
part has not run on GitHub and is **not tested**.

## Settings on GitHub (once, before the first version)

Do all six, in this order, **before** you create the first tag. Without number 4 the workflow
stops. A **bypass list** names who a rule does not apply to.

### 1. Changes to `main` only through a checked pull request

1. On the repository page: **Settings**, then in the left sidebar **Rules**, **Rulesets** (GitHub's
   documentation names this entry "Rulesets" twice), **New ruleset**, **New branch ruleset**.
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

1. **Settings**, **Rules**, **Rulesets**, **New ruleset**, **New tag ruleset**.
2. **Ruleset name:** `version tags`. **Enforcement status:** *Active*.
3. **Target tags**, **Add a target**, include by pattern: `v*`.
4. **Bypass list**, **Add bypass**: *Repository admin*, set to *Always allow*.
5. Tick **Restrict creations**, **Restrict updates**, **Restrict deletions** and
   **Block force pushes**.
6. **Create**.

Without the entry in step 4 you could not create a version tag yourself.

### 3. Lock published versions

**Settings** (the page **General**), scroll to **Releases**: tick **Enable release immutability**. It applies only to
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
   or tag rule**, **Ref type:** *Tag*, pattern `v*`, **Add rule**. This must be the only rule in
   the list; remove any other.

### 5. Actions only by their exact version

**Settings**, **Actions**, **General**, under **Actions permissions**: tick **Require actions to
be pinned to a full-length commit SHA**. Borrowed build steps can then not be swapped under the
same name. The workflows here already meet this.
If checks turn red right after you switch it on, switch it off again and report it.

### 6. Your account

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

4. **Actions**, the run named `release`. Wait until it asks for your approval. **Before** you
   approve:
   - The commit shown for the run must be the newest commit of `main` (on the repository's **Code**
     page). Then the whole run, including its workflow file, is what is on `main`. A tag on any
     other commit can carry a changed workflow: **Reject**.
   - The two also differ if another pull request was merged after you created the tag. That is
     harmless if you know that change, but **Reject** all the same. Nothing is published yet, so
     the number is still free: delete the tag, wait for the green checks of `main`, and repeat
     step 3.

     ```powershell
     git push origin --delete v0.1.0
     ```
     ```powershell
     git tag -d v0.1.0
     ```
   - That newest commit of `main` must be a change you know.
   - Open the job **same bytes on both** and **write down the value** it shows after `Linux:`, on
     paper or on your phone. This is what you compare with later.
5. **Review deployments**, tick `release`, **Approve and deploy**.
6. On the **Releases** page the version shows **Immutable**.

### If the run stops

Nothing is published, except as follows.

- **The job `tag, main, CI and environment` fails.** Its last lines say why. If they show
  `HTTP 404`, the environment `release` or its tag rule is missing. If they show `HTTP 403`, the
  workflow may not read the setting. This has not been tried on GitHub; report it. The same holds
  if the message says GitHub does not say whether admins can skip the approval.
- **The last step fails: the release is not confirmed as locked.** It may have been public, and
  may still be. The workflow never deletes a release. Read the message of the run, then open the
  **Releases** page:
  - **It says the release is a draft again:** turn on setting 3, delete the draft, then
    **Re-run failed jobs**.
  - **Anything else** (GitHub did not say, or could not turn it back into a draft): if the version
    shows **Immutable**, it is locked and nothing is wrong. If it does not, delete it there, turn
    on setting 3, and **do not use that version number again**: publish the next one.
- **A draft was left over** after another failure: delete the draft, then re-run.

A version number that was published and locked cannot be used again.

## Compare the file before you start it (user)

You need the value from somewhere **else** than the download page:
- **Owner:** the value you wrote down when you approved.
- **Colleague:** ask the owner, who sends or tells it to you directly.

Download the wheel from the version's page. Then **type** the line below into PowerShell, with the
version's number, and your value between the last quotation marks. The 64 characters you may type
or paste from your own note or from the owner's message; only the command line itself must not
come from a web page. Capitals do not matter, and a typing mistake gives `False`, never a wrong
`True`. Press Enter:

```powershell
(Get-FileHash "$HOME\Downloads\agent_airlock-0.1.0-py3-none-any.whl").Hash -eq "VALUE"
```

It must print `True`. If it prints `False`, check your typing; if it still does, do not use the
file. A command line from a web page could have been changed to print `True` for any file.
`Get-FileHash` is part of Windows, so the file is not asked to check itself.

The values on the release page (in `SHA256SUMS` and next to each file) come from the same place
as the file. They show that the download arrived whole, not that the file is the right one.

**What this comparison shows:** the file is the one built in the run that was approved. A file
exchanged afterwards, or a release somebody else made, does not match. **What it does not show:**
that the code is good; that no one changed the code or the workflow before you approved; that
your computer showed you the truth. This guide can be changed by the same person who could
change a release, so keep your own copy of the line.

With GitHub's command line program `gh` you can also check GitHub's signed *attestation*, which
says which workflow and tag built the file. This is optional:

```powershell
gh attestation verify "$HOME\Downloads\agent_airlock-0.1.0-py3-none-any.whl" -R matthiaskloft/agent-airlock --signer-workflow matthiaskloft/agent-airlock/.github/workflows/release.yml --source-ref refs/tags/v0.1.0
```

## Build it yourself

This is the stronger check: you do not rely on the file GitHub's machines made.

You need `git` and [uv](https://docs.astral.sh/uv/) 0.12.12 (the version the workflow uses; other
versions are not tried). In a fresh clone, with the version's tag:

```powershell
git switch --detach v0.1.0
```
```powershell
uv run --no-project --python 3.13.12 tools/build_wheel.py --out-dir dist
```

The first command puts the clone on exactly that version, outside any branch (Git calls this
"detached"). The second prints the value of the file it built, which must equal yours. `uv`
downloads Python 3.13.12 and the build tools listed in `tools/build-constraints.txt`; it refuses
a build tool whose value differs from the one written there.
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
