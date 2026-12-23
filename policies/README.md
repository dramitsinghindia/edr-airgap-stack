# Policies

`edrctl policy render --policy-dir policies --out build/wazuh-groups` merges these files into one Wazuh
group per file in `groups/`. Order: `global.yml` -> `regions/<region>.yml` -> `groups/<group>.yml`.
A key listed under `locked` cannot be set again further down; the render fails if it is.

Agents join a group at enrollment (`--group` in the installers). Ansible (`roles/wazuh_manager/tasks/groups.yml`)
creates the groups and uploads each `agent.conf` through the Wazuh API.

Settings: see `SCHEMA` in `edrctl/src/edrctl/policy.py`.
