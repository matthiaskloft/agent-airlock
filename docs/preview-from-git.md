# Previewing scripts that arrive through Git

For scripts that were written on another computer and sent through a Git hosting service. You
download them, and `airlock preview` reads everything it needs from the commit itself: the
scripts, the project's file and the invented data. Nothing is unpacked on your computer.

## 1 Download

Once, with one command (`<address>` is the repository's address, `<folder>` a new folder):

```powershell
git -c transfer.fsckObjects=true clone --bare <address> <folder>
```

`--bare` means: Git's store only, no files to open or run. `transfer.fsckObjects=true` makes Git
check what it receives. Do not add `--depth` or `--filter`: the download must be complete.

Later, to get what is new:

```powershell
git -C <folder> -c transfer.fsckObjects=true fetch origin "+refs/heads/*:refs/heads/*"
```

Use a key or token that can only read that one repository.

## 2 Preview

Take the commit ID (40 characters) from the hosting service or from the person or agent who sent
the request.

```powershell
airlock preview <commit> --config-in-commit airlock.toml --standin-in-commit <data folder> --repo <folder> --by <your name>
```

The two paths are paths **inside the commit**, written with `/`. Give both options, or neither.

The command first lists what it took from the commit: the project's file and the files of the
data folder, with their sizes. It then asks whether everything in that folder is invented. The
data come from whoever wrote the commit, so **look at the files on the hosting service before
you answer `yes`**. If you are not sure, do not.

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
