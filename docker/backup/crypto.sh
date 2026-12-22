#!/bin/sh
set -eu
umask 077

derive_key() {
  master_file="$1"
  context="$2"
  [ -r "$master_file" ] && [ -s "$master_file" ] || {
    echo "missing or unreadable key file: $master_file" >&2
    return 1
  }
  master="$(tr -d '\r\n' < "$master_file")"
  printf '%s' "$context" | openssl dgst -sha256 -hmac "$master" -r | cut -d' ' -f1
}

compute_hmac() {
  mac_key="$1"
  target="$2"
  openssl dgst -sha256 -hmac "$mac_key" -r "$target" | cut -d' ' -f1
}

cmd="${1:-}"
case "$cmd" in
  encrypt)
    [ "$#" -eq 5 ] || { echo "usage: crypto.sh encrypt <key_file> <in_file> <out_enc> <out_hmac>" >&2; exit 2; }
    key_file="$2"
    in_file="$3"
    out_enc="$4"
    out_hmac="$5"
    enc_key_file="$(mktemp /tmp/bk_enc.XXXXXX)"
    tmp_enc="${out_enc}.tmp.$$"
    tmp_hmac="${out_hmac}.tmp.$$"
    trap 'rm -f "$enc_key_file" "$tmp_enc" "$tmp_hmac"' EXIT
    chmod 600 "$enc_key_file"
    derive_key "$key_file" "enc" > "$enc_key_file"
    mac_key="$(derive_key "$key_file" "mac")"
    openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt \
      -in "$in_file" -out "$tmp_enc" -pass fd:3 3<"$enc_key_file"
    compute_hmac "$mac_key" "$tmp_enc" > "$tmp_hmac"
    chmod 600 "$tmp_enc" "$tmp_hmac"
    mv "$tmp_enc" "$out_enc"
    mv "$tmp_hmac" "$out_hmac"
    ;;
  decrypt)
    [ "$#" -eq 5 ] || { echo "usage: crypto.sh decrypt <key_file> <in_enc> <in_hmac> <out_file>" >&2; exit 2; }
    key_file="$2"
    in_enc="$3"
    in_hmac="$4"
    out_file="$5"
    [ -f "$in_enc" ] || { echo "missing ciphertext: $in_enc" >&2; exit 1; }
    [ -f "$in_hmac" ] || { echo "missing hmac: $in_hmac" >&2; exit 1; }
    mac_key="$(derive_key "$key_file" "mac")"
    expected="$(tr -d '\r\n ' < "$in_hmac")"
    actual="$(compute_hmac "$mac_key" "$in_enc")"
    if [ -z "$expected" ] || [ "$actual" != "$expected" ]; then
      echo "HMAC verification failed for $in_enc" >&2
      exit 1
    fi
    enc_key_file="$(mktemp /tmp/bk_dec.XXXXXX)"
    tmp_out="${out_file}.tmp.$$"
    trap 'rm -f "$enc_key_file" "$tmp_out"' EXIT
    chmod 600 "$enc_key_file"
    derive_key "$key_file" "enc" > "$enc_key_file"
    openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 \
      -in "$in_enc" -out "$tmp_out" -pass fd:3 3<"$enc_key_file"
    mv "$tmp_out" "$out_file"
    ;;
  *)
    echo "usage: crypto.sh <encrypt|decrypt> ..." >&2
    exit 2
    ;;
esac
