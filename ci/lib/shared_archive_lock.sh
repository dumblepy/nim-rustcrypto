#!/usr/bin/env bash
# Shared archive workspace lock and atomic bundle publish helpers.
#
# Scope: the shared rustcrypto-ffi dist/ + src/rustcrypto/vendor/ +
# versioned cache outputs used by the Nim manifest resolver and the CI gates.
# The lock key is the actual shared output directory
# (rustcrypto-ffi/dist/.shared-archive.lock), never a Cargo target cache path.
#
# Contract (T11, #121 scoped):
#   * Every #121 gate holds one exclusive lock from before preparing archives
#     until after its last consumer compile/link/read completes.
#   * Nested CI helpers (for example build_test_archives.sh called from a gate,
#     or test_wasi.sh called from the FRI gate) are reentrant: the owning
#     process exports the canonical lock path, child shells detect the match
#     and rely on the ancestor's inherited lock file descriptor without
#     acquiring a second file description (which would deadlock).
#   * Writers stage into a sibling temporary directory, validate/audit the
#     staged generation, then publish with a rollback-capable directory swap.
#     Readers must run under the same lock so they never observe the short
#     two-rename swap window.
#
# This file is sourced; it does not change shell options.

SHARED_ARCHIVE_LOCK_ENV_PATH="RUSTCRYPTO_CI_SHARED_ARCHIVE_LOCK"
SHARED_ARCHIVE_LOCK_ENV_OWNER="RUSTCRYPTO_CI_SHARED_ARCHIVE_LOCK_OWNER"
SHARED_ARCHIVE_LOCK_FD=9

shared_archive_lock_path() {
  local repo_root="$1" dist_dir
  [[ -n "$repo_root" && -d "$repo_root" ]] || {
    echo "shared_archive_lock: ERROR: repository root is missing: $repo_root" >&2
    return 1
  }
  dist_dir="$repo_root/rustcrypto-ffi/dist"
  if ! mkdir -p "$dist_dir"; then
    echo "shared_archive_lock: ERROR: cannot create dist directory: $dist_dir" >&2
    return 1
  fi
  if ! dist_dir="$(cd "$dist_dir" && pwd -P)"; then
    echo "shared_archive_lock: ERROR: cannot resolve dist directory: $dist_dir" >&2
    return 1
  fi
  printf '%s/.shared-archive.lock\n' "$dist_dir"
}

shared_archive_lock_acquire() {
  local repo_root="$1" wait_seconds="${2:-7200}"
  local lock_path lock_dir waited owner_pid
  if ! [[ "$wait_seconds" =~ ^[0-9]+$ ]]; then
    echo "shared_archive_lock: ERROR: wait timeout must be a non-negative integer: $wait_seconds" >&2
    return 1
  fi
  if [[ "${SHARED_ARCHIVE_LOCK_OWNED:-0}" == "1" ]]; then
    return 0
  fi
  if ! lock_path="$(shared_archive_lock_path "$repo_root")"; then
    return 1
  fi

  # Reentrant child helper: an ancestor already holds the lock for this exact
  # shared output path.  Do not open a second file description or release it.
  if [[ "${!SHARED_ARCHIVE_LOCK_ENV_PATH:-}" == "$lock_path" ]]; then
    local owner="${!SHARED_ARCHIVE_LOCK_ENV_OWNER:-}"
    if ! [[ "$owner" =~ ^[1-9][0-9]*$ ]]; then
      echo "shared_archive_lock: ERROR: invalid inherited lock owner marker: $owner" >&2
      return 1
    fi
    SHARED_ARCHIVE_LOCK_OWNED=0
    SHARED_ARCHIVE_LOCK_REENTRANT=1
    SHARED_ARCHIVE_LOCK_PATH="$lock_path"
    return 0
  fi

  SHARED_ARCHIVE_LOCK_REENTRANT=0
  if command -v flock >/dev/null 2>&1; then
    if ! eval "exec ${SHARED_ARCHIVE_LOCK_FD}>\"\$lock_path\""; then
      echo "shared_archive_lock: ERROR: cannot open lock file: $lock_path" >&2
      return 1
    fi
    if ! flock -n "$SHARED_ARCHIVE_LOCK_FD"; then
      echo "==> waiting for shared archive lock: $lock_path" >&2
      if ! flock -w "$wait_seconds" "$SHARED_ARCHIVE_LOCK_FD"; then
        echo "shared_archive_lock: ERROR: timed out after ${wait_seconds}s waiting for shared archive lock: $lock_path" >&2
        eval "exec ${SHARED_ARCHIVE_LOCK_FD}>&-"
        return 1
      fi
    fi
    SHARED_ARCHIVE_LOCK_MODE="flock"
  else
    lock_dir="${lock_path}.dir"
    waited=0
    while ! mkdir "$lock_dir" 2>/dev/null; do
      owner_pid=""
      if [[ -f "$lock_dir/pid" ]]; then
        if ! owner_pid="$(cat "$lock_dir/pid" 2>/dev/null)"; then
          owner_pid=""
        fi
      fi
      if [[ "$owner_pid" =~ ^[1-9][0-9]*$ ]] && ! kill -0 "$owner_pid" 2>/dev/null; then
        rm -rf -- "$lock_dir"
        continue
      fi
      if [[ "$waited" -ge "$wait_seconds" ]]; then
        echo "shared_archive_lock: ERROR: timed out after ${wait_seconds}s waiting for shared archive lock: $lock_dir" >&2
        return 1
      fi
      if [[ "$waited" -eq 0 ]]; then
        echo "==> waiting for shared archive lock: $lock_path" >&2
      fi
      sleep 1
      waited=$((waited + 1))
    done
    if ! printf '%s\n' "$$" >"$lock_dir/pid"; then
      rm -rf -- "$lock_dir"
      echo "shared_archive_lock: ERROR: cannot record lock owner in $lock_dir" >&2
      return 1
    fi
    SHARED_ARCHIVE_LOCK_MODE="mkdir"
    SHARED_ARCHIVE_LOCK_DIR="$lock_dir"
  fi

  SHARED_ARCHIVE_LOCK_OWNED=1
  SHARED_ARCHIVE_LOCK_PATH="$lock_path"
  export RUSTCRYPTO_CI_SHARED_ARCHIVE_LOCK="$lock_path"
  export RUSTCRYPTO_CI_SHARED_ARCHIVE_LOCK_OWNER="$$"
  echo "==> shared archive lock acquired: $lock_path mode=$SHARED_ARCHIVE_LOCK_MODE" >&2
  return 0
}

shared_archive_lock_release() {
  if [[ "${SHARED_ARCHIVE_LOCK_OWNED:-0}" != "1" ]]; then
    return 0
  fi
  local status=0
  if [[ "${SHARED_ARCHIVE_LOCK_MODE:-}" == "flock" ]]; then
    eval "exec ${SHARED_ARCHIVE_LOCK_FD}>&-"
  elif [[ "${SHARED_ARCHIVE_LOCK_MODE:-}" == "mkdir" ]]; then
    if [[ -n "${SHARED_ARCHIVE_LOCK_DIR:-}" && -d "$SHARED_ARCHIVE_LOCK_DIR" ]]; then
      local owner=""
      if [[ -f "$SHARED_ARCHIVE_LOCK_DIR/pid" ]]; then
        if ! owner="$(cat "$SHARED_ARCHIVE_LOCK_DIR/pid" 2>/dev/null)"; then
          owner=""
        fi
      fi
      if [[ "$owner" == "$$" ]]; then
        if ! rm -rf -- "$SHARED_ARCHIVE_LOCK_DIR"; then
          echo "shared_archive_lock: ERROR: failed to remove lock directory: $SHARED_ARCHIVE_LOCK_DIR" >&2
          status=1
        fi
      else
        echo "shared_archive_lock: ERROR: refusing to remove lock owned by '$owner': $SHARED_ARCHIVE_LOCK_DIR" >&2
        status=1
      fi
    fi
  fi
  SHARED_ARCHIVE_LOCK_OWNED=0
  unset RUSTCRYPTO_CI_SHARED_ARCHIVE_LOCK
  unset RUSTCRYPTO_CI_SHARED_ARCHIVE_LOCK_OWNER
  return "$status"
}

shared_archive_publish_dir() {
  local staging="$1" final="$2"
  if [[ -z "$staging" || ! -d "$staging" || -L "$staging" ]]; then
    echo "shared_archive_publish: ERROR: staging bundle is missing or not a directory: $staging" >&2
    return 1
  fi
  if [[ ! -s "$staging/manifest.json" || -L "$staging/manifest.json" ]]; then
    echo "shared_archive_publish: ERROR: staging bundle has no non-empty regular manifest.json: $staging" >&2
    return 1
  fi
  if [[ -z "$final" ]]; then
    echo "shared_archive_publish: ERROR: final bundle path is empty" >&2
    return 1
  fi
  local parent base backup had_final=0
  parent="$(dirname "$final")"
  base="$(basename "$final")"
  if ! mkdir -p "$parent"; then
    echo "shared_archive_publish: ERROR: cannot create bundle parent: $parent" >&2
    return 1
  fi
  parent="$(cd "$parent" && pwd -P)" || return 1
  final="$parent/$base"
  backup="$parent/.${base}.previous"
  if [[ "$staging" == "$final" ]]; then
    echo "shared_archive_publish: ERROR: staging and final paths are identical: $final" >&2
    return 1
  fi

  # Recover a previous interrupted swap so an old complete generation is
  # restored before publishing a new one.
  if [[ ! -e "$final" && -d "$backup" && ! -L "$backup" ]]; then
    if ! mv "$backup" "$final"; then
      echo "shared_archive_publish: ERROR: failed to restore previous bundle: $backup" >&2
      return 1
    fi
  fi
  if [[ -e "$final" && -d "$backup" && ! -L "$backup" ]]; then
    if ! rm -rf -- "$backup"; then
      echo "shared_archive_publish: ERROR: failed to remove stale backup bundle: $backup" >&2
      return 1
    fi
  fi
  if [[ -e "$final" ]]; then
    if [[ ! -d "$final" || -L "$final" ]]; then
      echo "shared_archive_publish: ERROR: final bundle path is not a directory: $final" >&2
      return 1
    fi
    if ! mv "$final" "$backup"; then
      echo "shared_archive_publish: ERROR: failed to move current bundle aside: $final" >&2
      return 1
    fi
    had_final=1
  fi
  if ! mv "$staging" "$final"; then
    if [[ "$had_final" -eq 1 ]]; then
      if ! mv "$backup" "$final"; then
        echo "shared_archive_publish: ERROR: publish failed and rollback failed: $backup -> $final" >&2
        return 1
      fi
    fi
    echo "shared_archive_publish: ERROR: failed to publish staged bundle: $staging -> $final" >&2
    return 1
  fi
  if [[ "$had_final" -eq 1 ]]; then
    if ! rm -rf -- "$backup"; then
      echo "shared_archive_publish: ERROR: published bundle but failed to remove backup: $backup" >&2
      return 1
    fi
  fi
  return 0
}
