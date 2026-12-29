#!/bin/sh
# The name that the project had before 1.0.0 stands only where it is needed: the thanks and the way from an
# earlier version in the README, and the module with which data and files of earlier versions are read.
set -eu
found=$(git grep -n -i -E 'open[-_]?appsec' -- . ':!README.md' ':!src/oas_waf_control/before_1_0.py' ':!.github/scripts/names.sh' || true)
in_readme=$(grep -c -i -E 'open[-_]?appsec' README.md)
if [ -n "$found" ] || [ "$in_readme" -gt 2 ]; then
  echo "the old name stands in a new place:"
  echo "$found"
  grep -n -i -E 'open[-_]?appsec' README.md
  exit 1
fi
# The interface is OAS WAF Control. Only the check of the settings knows the prefix that a release candidate had.
found=$(git grep -n -i -E 'oas[-_ ]waf[-_ ]ui|oas_ui_' -- . ':!src/oas_waf_control/config.py' ':!tests/test_config.py' \
  ':!.github/scripts/names.sh' || true)
if [ -n "$found" ]; then
  echo "another name of the interface stands here:"
  echo "$found"
  exit 1
fi
