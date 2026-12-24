# Sourced from the project root.
source kernel/upstream.env
images="${UNSPIN_HOME:-$HOME/.unspin}/images/$UNKERNEL_TAG"
check_sha256() {
  if [[ ! -f $2 || $(shasum -a 256 "$2" | cut -d' ' -f1) != "$1" ]]; then
    echo "Missing or mismatched $2. Use unspin 0.2.0 prepare." >&2
    exit 1
  fi
}
