#!/bin/bash
# CI only, on GitHub's disposable Linux machine: the owner's two files, pins.toml and owner.toml.
# Never run on a person's machine: it makes an account and writes in /etc as root.
#
#   owner_files_ci.sh before   before `provision`: every refusal, each with a counter-test in which
#                              an account without any privilege does write; ends with the files
#                              created by the owner's commands
#   owner_files_ci.sh after    on the provisioned host: `airlock settings` changes the settings and
#                              records it; neither that account nor the runner user can
set -eu
project="$RUNNER_TEMP/airlock.toml"
pins_draft="$RUNNER_TEMP/pins-draft.toml"; owner_draft="$RUNNER_TEMP/owner-draft.toml"
dir=/etc/agent-airlock; pins=$dir/pins.toml; owner=$dir/owner.toml
air() { "$GITHUB_WORKSPACE/.venv/bin/airlock" "$@"; }
ordinary() { sudo -n -H -u airlock-ordinary -- "$@"; }
runner() { sudo -n -H -u "$RUNNER_USER" -- "$@"; }
fail() { echo "== FAILED: $1"; exit 1; }
no_counter_test() { fail "the ordinary account could not write (no counter-test)"; }
root_file() { sudo -n install -m "${3:-0644}" -o root -g root "$1" "$2"; }
show() { sudo -n stat -c "%U:%G %a %n" "$dir" "$1"; }

# The kit's verdict on the files is the first line of a provision dry run. The owner settings are
# read first. verdict trusted | verdict <"pins" or "owner settings"> <code>
verdict() {
  local code=0 out first
  out=$(air provision) || code=$?
  first=$(printf '%s\n' "$out" | head -n 1); echo "   | $first (exit $code)"
  if [ "$1" = trusted ]; then
    case "$first" in "pins: $pins could only have been written by the administrator;"*) return 0 ;; esac
  elif [ "$code" = 1 ]; then
    case "$first" in "refused: $1: $2: "*) return 0 ;; esac
  fi
  fail "expected $*"
}

# expect <exit code> <typed> <command...>; the output is in $said
expect() {
  local want=$1 typed=$2 code=0; shift 2
  said=$(printf '%s' "$typed" | "$@" 2>&1) || code=$?
  printf '%s\n' "$said" | sed 's/^/   | /'
  [ "$code" = "$want" ] || fail "exit $code, not $want: $*"
}
has() { case "$said" in *"$1"*) ;; *) fail "not said: $1" ;; esac; }

before() {
  sudo -n timeout 300 useradd --shell /bin/sh airlock-ordinary
  cd /  # the checkout is not readable by the ordinary account
  echo "== 1. no file; then only the owner settings"
  verdict "owner settings" missing
  sudo -n install -d -m 0755 -o root -g root "$dir"
  root_file "$owner_draft" "$owner"
  verdict pins missing
  root_file "$pins_draft" "$pins"
  verdict trusted
  for name in pins owner; do
    if [ $name = pins ]; then file=$pins draft=$pins_draft label=pins
    else file=$owner draft=$owner_draft label="owner settings"; fi
    append="echo '# written by the ordinary account' >> $file"
    echo "== 2. $name: the ordinary account's own file, valid content, mode 0644"
    sudo -n install -m 0644 -o airlock-ordinary -g airlock-ordinary "$draft" "$file"
    ordinary sh -c "$append" || no_counter_test
    show "$file"; verdict "$label" owner_is_not_root
    echo "== 3a. $name: root's file, writable by others"
    root_file "$draft" "$file" 0666
    ordinary sh -c "$append" || no_counter_test
    show "$file"; verdict "$label" others_can_write
    echo "== 3b. $name: root's file, writable by a group the ordinary account is in"
    sudo -n install -m 0664 -o root -g airlock-ordinary "$draft" "$file"
    ordinary sh -c "$append" || no_counter_test
    show "$file"; verdict "$label" others_can_write
    echo "== 4. $name: root's file, mode 0644, in a folder others may write: replaced"
    root_file "$draft" "$file"
    sudo -n chmod 0777 "$dir"
    if ordinary sh -c "echo x >> $file"; then fail "the file itself was writable"; fi
    ordinary sh -c "cp $file $dir/new && echo '# replaced' >> $dir/new && mv -f $dir/new $file" || no_counter_test
    show "$file"; verdict "owner settings" folder_others_can_write
    sudo -n chmod 0755 "$dir"
    echo "== 5. $name: a link in the place of the file"
    sudo -n rm "$file"
    root_file "$draft" /etc/airlock-elsewhere.toml
    sudo -n ln -s /etc/airlock-elsewhere.toml "$file"
    verdict "$label" not_a_regular_file
    sudo -n rm "$file" /etc/airlock-elsewhere.toml
    root_file "$draft" "$file"
    verdict trusted
  done
  sudo -n rm -r "$dir"
  echo "== 6. the owner's commands: dry run, wrong confirmation, apply, again, another draft"
  settings=(air settings --by ci --from)
  expect 0 "" "${settings[@]}" "$owner_draft"
  expect 0 "" air pins --from "$pins_draft"
  expect 1 $'yes\n' "${settings[@]}" "$owner_draft" --apply
  expect 1 $'yes\n' air pins --from "$pins_draft" --apply
  test ! -e "$dir" || fail "something was created without the confirmation"
  expect 0 $'owner.toml\n' "${settings[@]}" "$owner_draft" --apply
  expect 0 $'pins.toml\n' air pins --from "$pins_draft" --apply
  show "$pins"; show "$owner"
  sudo -n cmp "$pins_draft" "$pins"; sudo -n cmp "$owner_draft" "$owner"
  verdict trusted
  expect 0 "" air pins --from "$pins_draft" --apply; has kept
  expect 0 "" "${settings[@]}" "$owner_draft" --apply; has kept
  { cat "$pins_draft"; echo; } > "$RUNNER_TEMP/other-draft.toml"
  expect 1 $'pins.toml\n' air pins --from "$RUNNER_TEMP/other-draft.toml" --apply
  sudo -n cmp "$pins_draft" "$pins"
  echo "== 7. the ordinary account tries what is ruled out"
  refused_to ordinary
  verdict trusted
}

# refused_to <ordinary or runner>: append, create beside, remove, replace; the files stay as they are
refused_to() {
  local who=$1 file was
  for file in "$pins" "$owner"; do
    was=$(sudo -n sha256sum "$file")
    "$who" cat "$file" > /dev/null
    if "$who" sh -c "echo x >> $file"; then fail "$who appended to $file"; fi
    if "$who" sh -c "echo x > $dir/beside"; then fail "$who created a file"; fi
    if "$who" rm -f "$file"; then fail "$who removed $file"; fi
    if "$who" mv -f "$file" "$dir/away"; then fail "$who moved $file"; fi
    [ "$was" = "$(sudo -n sha256sum "$file")" ] || fail "$file changed"
  done
}

after() {
  cd /
  kit() { runner /usr/local/bin/airlock "$@"; }
  ledger=/var/lib/airlock/ledger.jsonl
  new="$RUNNER_TEMP/new-owner.toml"
  settings=(air settings --by ci --from "$new")
  echo "== 1. neither account can change the settings"
  refused_to ordinary; refused_to runner
  echo "== counter-test: opened to all, the runner user does change them, and the gate refuses"
  sudo -n chmod 0666 "$owner"
  runner sh -c "echo '# x' >> $owner" || no_counter_test
  expect 1 "" kit ledger-verify "$ledger"; has "refused: owner settings: others_can_write: "
  root_file "$owner_draft" "$owner"
  expect 0 "" kit ledger-verify "$ledger"; has "0 entries;"
  echo "== 2. a project's file with an owner's setting, or above a maximum"
  for extra in '[hosts.linux]\nuser = "someone"' '[limits]\nruns_per_day = 0' '[maximum]\npids = 4096'; do
    { cat "$project"; printf "\n$extra\n"; } | sudo -n tee /tmp/airlock-ci-project.toml > /dev/null
    expect 2 "" kit --config /tmp/airlock-ci-project.toml shape /tmp/none.tsv; has "set by the owner, not by the project"
  done
  sed 's/^pids = 64/pids = 65/' "$project" | sudo -n tee /tmp/airlock-ci-project.toml > /dev/null
  expect 2 "" kit --config /tmp/airlock-ci-project.toml shape /tmp/none.tsv; has "run.pids is above the owner's maximum"
  sudo -n rm /tmp/airlock-ci-project.toml
  echo "== 3. the owner's command on the installed host"
  sed 's/^output_size = "64m"/output_size = "32m"/' "$owner_draft" > "$new"
  expect 1 $'owner.toml\n' "${settings[@]}" --apply; has "run.output_size: the installation was made from it"
  sed 's/^runs_per_day = 2/runs_per_day = 1/' "$owner_draft" > "$new"
  expect 0 "" "${settings[@]}"; has "limits.runs_per_day: 2 -> 1"
  expect 1 $'yes\n' "${settings[@]}" --apply
  sudo -n cmp "$owner_draft" "$owner"
  expect 0 "" kit ledger-verify "$ledger"; has "0 entries;"
  expect 0 $'owner.toml\n' "${settings[@]}" --apply
  show "$owner"; sudo -n cmp "$new" "$owner"
  test ! -e "$owner.new" || fail "the temporary file is left"
  sudo -n tail -n 1 "$ledger" | grep -F '"purpose":"settings"' | grep -F '"state":"done"' | grep -F "$(sha256sum "$new" | cut -d' ' -f1)"
  expect 0 "" kit ledger-verify "$ledger"; has "2 entries;"
  expect 0 $'' "${settings[@]}" --apply; has "no change of the owner settings is open"
  refused_to runner
  expect 0 "" air doctor; has "ok      owner_settings_owner_only"
  has "ok      owner_settings_change_finished"
  echo "== owner's files: every refusal and every counter-test was shown"
}

case "${1-}" in
  before) before ;;
  after) after ;;
  *) echo "usage: owner_files_ci.sh before|after" >&2; exit 2 ;;
esac
