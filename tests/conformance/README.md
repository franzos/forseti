# OpenID conformance

Runs the OpenID Foundation conformance suite (release-v5.3.3, self-hosted in containers) against a fully native Forseti (`identity-native,oauth-native`). Forseti has no TLS listener, so an nginx container terminates TLS on `https://localhost:3443` with a certificate generated for the run, and `[self].url` is set to that origin through `FORSETI_SELF__URL`.

## Run

```sh
cargo build --bin forseti --no-default-features --features identity-native,oauth-native
make conformance                                                      # Basic and Config
PLANS="basic config formpost rp-logout bc-logout" make conformance    # all five
```

On Guix: `guix shell -m manifest.scm rust:tools make -- make conformance`.

It needs a container engine (`CONTAINER`, default `podman`), `openssl`, `git`, `curl` and `jq`, `host.containers.internal` resolving to `127.0.0.1` in `/etc/hosts`, and ports 3000, 8081, 3443, 8089, 8091 and 27017 free. It needs no compose stack: no mail goes out and no upstream is called.

| Variable | Default | |
| --- | --- | --- |
| `PLANS` | `basic config` | Any of `basic`, `config`, `formpost`, `rp-logout`, `bc-logout` |
| `CONTAINER` | `podman` | Container engine |
| `KEEP` | `0` | `1` leaves Forseti and the containers up; the suite UI is at `http://127.0.0.1:8089/` |
| `FORSETI_CONFIG_PATH` | `config.ci.native-oauth.toml` | The config Forseti starts with |

## CI

`.github/workflows/conformance.yml` runs Basic and Config every Wednesday and on `workflow_dispatch`, on a debug build of the native binary. It isn't a gate: it never runs on a pull request or in the release path. On failure it uploads `target/conformance/results/` and the logs. `make conformance` is the same run locally.

## What it does

`run.sh` checks out the suite's `scripts/` at the pinned commit, generates the certificate, starts mongo, the suite server and nginx (`forseti-conf-*`, images pinned by digest), starts Forseti on a fresh database, seeds it with `examples/seed_conformance_native.rs`, checks the issuer through the TLS front and runs each plan with the suite's `run-test-plan.py` in a Python container. It stops everything on exit.

Everything it writes is under `target/conformance/`: one log per plan, the suite's export per plan in `results/`, `forseti.log` and the container logs.

A run is clean when the runner exits 0 for every plan, no module ends FAILED, UNKNOWN or INTERRUPTED, and each plan ran the number of modules `run.sh` expects. A module the suite leaves in REVIEW (a page a person has to look at) doesn't fail a run.

## Files

- `forseti-native.json`, `forseti-native-nobc.json`: the suite configuration. The second names clients without a back-channel logout URI; RP-initiated logout runs with it. The client ids, secrets and the RSA key in them are test-only and published here; the seed reads them from these files.
- `expected-failures.json`, `expected-skips.json`: the results that are expected, in the runner's format, each with a `comment` that says why and a `plan` that names the plan it belongs to. The runner fails on an expected entry that doesn't occur, so `run.sh` gives each plan only its own entries.
- `nginx.conf`: the plain front the suite needs on 8089 and the TLS front for Forseti on 3443.
