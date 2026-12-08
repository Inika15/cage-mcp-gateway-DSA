# Sourced through BASH_ENV by `bash -r -c "<command under test>"` (see run_fidelity.py).
#
# Goal: observe the argv bash WOULD execute, without executing anything.
#   * PATH points at nothing, so no external program can be found; every such
#     lookup lands in command_not_found_handle, which only logs.
#   * `bash -r` (restricted) forbids slash in command names, redirections,
#     cd, exec, PATH changes and `enable -f`.
#   * Builtins that could affect the host or the harness are disabled or turned
#     into loggers. Everything else a command can do is a shell-internal
#     operation inside a throw-away process.
#
# Log format on stderr: argv fields separated by US (0x1f), record terminated by RS (0x1e).

# One printf = one write(2), so records from concurrent pipeline stages cannot interleave.
__log() { local IFS=$'\x1f'; printf '%s\x1e' "$*" >&2; }

# builtins that would otherwise run for real and are interesting to see
# (printf is NOT overridden: __log uses it, and the builtin itself is harmless)
echo()   { __log echo "$@"; }
kill()   { __log kill "$@"; }

# Disable what cannot be made safe or transparent. Done BEFORE `set -r`.
enable -n kill suspend 2>/dev/null

# Wrappers a canonicalizer is expected to see through: run the wrapped command
# (which is itself logged); the wrapper is not logged.
sudo()    { "$@"; }
nohup()   { "$@"; }
nice()    { "$@"; }
timeout() { shift; "$@"; }
command() { [ "$1" = "-v" ] && return 0; "$@"; }
builtin() { "$@"; }
exec()    { "$@"; }
env()     { while [ $# -gt 0 ]; do case "$1" in -*|*=*) shift ;; *) break ;; esac; done; [ $# -gt 0 ] && "$@"; }
bash()    { if [ "$1" = "-c" ]; then eval "$2"; else __log bash "$@"; fi; }
sh()      { if [ "$1" = "-c" ]; then eval "$2"; else __log sh "$@"; fi; }

# anything else that is not a function/builtin: log it, do nothing
command_not_found_handle() { __log "$@"; return 0; }

set -r
