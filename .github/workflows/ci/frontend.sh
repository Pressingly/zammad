#!/usr/bin/env bash

set -o errexit
set -o pipefail

pnpm install
pnpm test
