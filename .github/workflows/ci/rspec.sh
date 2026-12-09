#!/usr/bin/env bash

set -o errexit
set -o pipefail

# shellcheck disable=SC1091
source /etc/profile.d/rvm.sh
# shellcheck disable=SC1091
source .gitlab/environment.env

# The first boot on a fresh database creates the mpass settings, and their frontend broadcast
#   loads the GraphQL schema before spec files can register test queries (graphql_channel_spec).
echo "Creating the boot-time settings…"
bundle exec rails runner 'Zammad::MpassLogout.sync_settings! || abort("mpass settings not synced")'

echo "Running basic rspec tests, slice ${CI_NODE_INDEX}/${CI_NODE_TOTAL}…"
bundle exec rspec --require ./spec/rspec_extensions.rb --exclude-pattern "spec/system/**/*_spec.rb" -t ~searchindex -t ~integration -t ~required_envs
