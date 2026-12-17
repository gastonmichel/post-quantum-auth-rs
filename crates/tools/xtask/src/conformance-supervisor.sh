# Starts the servers of `cargo xtask conformance`, stops them, and deletes the directory of the
# run (QA-16). The argument is that directory.
#
# The standard input is a pipe from the xtask. It ends when the xtask ends, also after a signal
# that the xtask cannot catch. Thus the servers never stay in operation without the xtask.
set -u
run=$1
declare -A names=()

clean() {
  trap '' TERM INT HUP
  local pid count
  for pid in "${!names[@]}"; do kill -TERM "$pid" 2>/dev/null; done
  for ((count = 0; count < 100; count++)); do
    local alive=0
    for pid in "${!names[@]}"; do kill -0 "$pid" 2>/dev/null && alive=1; done
    [ "$alive" -eq 0 ] && break
    sleep 0.1
  done
  for pid in "${!names[@]}"; do kill -KILL "$pid" 2>/dev/null; done
  wait
  rm -rf -- "$run"
}
trap clean EXIT
trap 'exit 1' TERM INT HUP

# Waits for `limit` seconds. The shell ends if the input ended.
pause() {
  IFS= read -r -t "$1" _
  [ $? -gt 128 ] || exit 0
}

# The xtask makes this file after all the other files.
until [ -e "$run/ready" ]; do pause 0.1; done

for file in "$run"/start/*; do
  name=${file##*/}
  bash "$file" >"$run/log/$name.log" 2>&1 </dev/null &
  names[$!]=$name
done

ended=
while true; do
  pause 0.5
  for pid in "${!names[@]}"; do
    if [ -z "$ended" ] && ! kill -0 "$pid" 2>/dev/null; then
      ended=${names[$pid]}
      echo "$ended"
    fi
  done
done
