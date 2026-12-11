#!/usr/bin/env bash

set -o errexit
set -o pipefail

# shellcheck disable=SC1091
source /etc/profile.d/rvm.sh

bundle config set --local deployment 'true'
bundle install -j "$(nproc)"
