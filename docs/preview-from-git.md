# Previewing scripts that arrive through Git

For scripts that were written on another computer and sent through a Git hosting service. You
download them, and `airlock preview` reads everything it needs from the commit itself: the
scripts, the project's file and the invented data. Nothing is unpacked on your computer.

## 1 Download

The computer that runs the scripts gets a key that can **only read this one repository**.

- **Do not sign in to GitHub on that computer**, neither in a browser nor in Git.
- **Do not use an `https://` address.** Windows would offer to sign you in through the browser.
- **Never put a token into an address.** Git stores it in readable form.

Do steps 1 to 4 once. You need Git and Windows' OpenSSH client (`ssh-keygen`).

### Step 1: make the key, on the computer that runs the scripts

```powershell
New-Item -ItemType Directory -Force "$HOME\.ssh"
```

```powershell
ssh-keygen -t ecdsa -b 384 -C "airlock-read-only" -f "$HOME\.ssh\airlock_readonly"
```

It asks for a passphrase twice. Choose one and remember it; do not leave it empty. Two files
appear. `airlock_readonly` is the private key: it never leaves this computer.
`airlock_readonly.pub` is the public key, one line of text, and is not secret:

```powershell
Get-Content "$HOME\.ssh\airlock_readonly.pub"
```

### Step 2: register the public key, on your other computer

Take the `.pub` file (or its one line) to the computer where you are signed in to GitHub, for
example on a USB stick. There:

1. Open the repository's page, then **Settings** (it may be under the **...** menu).
2. In the sidebar, **Deploy Keys**, then **Add deploy key**.
3. Enter a title, and paste the line into **Key**.
4. **Leave "Allow write access" unticked.** That makes the key read-only.
5. **Add key**.

**Add it only on the repository's own "Deploy keys" page, never on your account's "SSH and GPG
keys" page.** A key added to your account can read and change every repository of the account.

If there is no such button, or GitHub refuses the key, ask whoever administers the repository.
A deploy key does not expire: delete it on the same page when the computer is no longer used.
GitHub's own description:
[managing deploy keys](https://docs.github.com/en/authentication/connecting-to-github-with-ssh/managing-deploy-keys).

### Step 3: have GitHub's fingerprints at hand

Open
[GitHub's SSH key fingerprints](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints)
on your other computer. You need them in the next step.

### Step 4: download, on the computer that runs the scripts

Replace `OWNER/REPOSITORY` with the repository's name, and `<folder>` with a new folder:

```powershell
git clone --bare -c transfer.fsckObjects=true -c "core.sshCommand=ssh -i ~/.ssh/airlock_readonly -o IdentitiesOnly=yes -l git" ssh://github.com/OWNER/REPOSITORY.git <folder>
```

On a managed computer whose home folder is on the network, `~` can mean another folder than
`$HOME`: the key is then not found, and the download fails with "permission denied". Nothing is
exposed; ask whoever manages the computer.

`-l git` is the user name GitHub expects from everyone; it is not your account.

The first time, it shows a **fingerprint** and asks whether to go on. Compare it character by
character with the one of the same type (for example ED25519) on GitHub's page. Type `yes` only
if they are the same; otherwise type `no` and stop. Then it asks for your passphrase.

`--bare` means: Git's store only, no files to open or run. `transfer.fsckObjects=true` makes Git
check what it receives. Do not add `--depth` or `--filter`: the download must be complete.

### Later: get what is new

```powershell
git -C <folder> fetch origin "+refs/heads/*:refs/heads/*"
```

It uses the same key, asks for the passphrase, and checks what it receives, as set up in step 4.

## 2 Preview

Take the commit ID (40 characters) from the hosting service or from the person or agent who sent
the request.

```powershell
airlock preview <commit> --config-in-commit airlock.toml --standin-in-commit <data folder> --repo <folder> --by <your name>
```

The two paths are paths **inside the commit**, written with `/`. Give both options, or neither.

The command first lists what it took from the commit: the project's file and the files of the
data folder, with their sizes. It then asks whether everything in that folder is invented. The
data come from whoever wrote the commit, so **look at the files on your other computer before
you answer `yes`**, not by signing in here. If you are not sure, do not.

## 3 Approve

`approve` takes the project's file from the commit you approve, so you need no copy of it:

```powershell
airlock approve <shape> --binding-hash <hash> --commit <commit> --vault <label> --by <your name> --config-in-commit airlock.toml --repo <folder>
```

`<shape>` and `<hash>` are what `preview` showed. (On a Linux runner host, `<shape>` is the path
of the kept shape file, and `--ledger` is required.)

## What this does not protect against

- **Real data that reached the repository.** Nothing can tell real data from invented data. Such
  data are then already on the hosting service; do not answer `yes`.
- **A wrong commit.** The kit takes exactly the commit you name. It cannot tell whether that is
  the one you reviewed.
- **The scripts themselves.** Read them before you approve; nothing checks that you did.
- **A fault in Git.** Downloading runs nothing from the repository, but Git still has to read
  what an agent wrote. Keep Git up to date.
- **Opening the files.** Once you check the repository out or open its files in an editor, the
  protections above no longer apply.

Details and limits: [formats.md](formats.md#127-from-the-commit).
