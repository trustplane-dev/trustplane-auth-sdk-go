#!/bin/sh
set -eu

files=$(gofmt -l .)
if [ -n "$files" ]; then
  echo "$files"
  exit 1
fi
