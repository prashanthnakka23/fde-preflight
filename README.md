# fde-preflight

Find out what breaks in a customer's environment before you promise a date.

```
python preflight.py --demo
```

## The problem

The gap between "it works on our infrastructure" and "it works on theirs" is
where forward-deployed timelines go to die. Not because the software is wrong,
but because of things nobody wrote down: egress is forced through a
TLS-intercepting proxy, the secret exists but the workload identity cannot read
it, the managed Postgres does not allow `pgvector`, the node clock drifted
enough to break token validation.

Each of those surfaces days apart, each one looks like a different problem, and
each one needs someone who does not work for you to go change something. By the
time the third one lands you have already given a date.

This runs inside the target environment on day one and finds all of them at
once.

## What it produces

```
  BLOCKING — deployment will not work until these are closed

  1. egress api.anthropic.com:443  [customer]
     TLS verification failed: self signed certificate in certificate chain
     A TLS-intercepting proxy is re-signing this connection. Either get the
     corporate CA bundle mounted into the container, or get this host added to
     the proxy bypass list. Do not disable verification.

  2. extension vector  [customer]
     not installed
     CREATE EXTENSION vector; requires superuser or the rds_superuser role. On
     managed Postgres confirm vector is on the provider's allowed-extensions
     list before promising a date.

  3. binary curl  [us]
     not on PATH
     curl is missing from the runtime image. Add it to the Dockerfile rather
     than installing it on the host.

  NO-GO  3 blocking (2 customer-owned, 1 ours)
```

## The part that matters

Every finding carries an **owner**: `customer` or `us`.

That field is the whole design. "Egress to the model API is blocked" is a
sentence that sits in a Slack channel for a week. "Egress to
api.anthropic.com:443 is blocked, customer network team owns it, here is the
exact rule" is a line item that gets assigned to a named person in a status
meeting.

The report is not a log. It is the artifact you take into a room with people who
do not report to you, and the split at the bottom — *3 blocking, 2 customer-owned,
1 ours* — is the sentence that sets expectations before a date exists to miss.

## What it checks

| Check | Catches |
|---|---|
| **Egress** | DNS, TCP reachability and TLS verification, reported separately because each needs a different team |
| **Secrets** | Present, non-empty, plausible length. Values are never read into the report |
| **Compute** | Memory, disk, required binaries, GPU and driver |
| **Datastore** | Reachability and required extensions, with no driver dependency |
| **Clock** | Drift against an HTTPS `Date` header |

Separating the three egress failure modes is deliberate. A failure reported as
"cannot reach the API" sends everyone to the firewall team. A DNS failure is the
DNS team, a connect timeout is the network team, and a TLS verification failure
is the PKI team. Collapsing them costs a day each time.

The clock check earns its place for the same reason. Drift shows up as OAuth and
signed-request failures three layers away from the cause, and nobody checks the
clock first.

## Design notes

**It never raises.** A check that crashes becomes a finding, because whatever
broke the probe will break the deployment. Causes get reported, not swallowed.

**No driver dependencies.** The datastore check is a TCP probe plus an optional
`psql` call. A preflight tool that needs `psycopg2` installed before it can tell
you anything is a preflight tool you cannot run on day one, which is the only
day it matters.

**Secret values never leave the process.** Presence, emptiness and length only.
The most common real failure is a secret that resolves to an empty string, and
you can detect that without reading it.

**Advisory findings are separate from blocking ones.** A report where everything
is urgent gets ignored on the second run.

## Running it

```bash
pip install -r requirements.txt

python preflight.py --demo                      # simulated hostile environment
python preflight.py --profile profile.example.yml
python preflight.py --profile p.yml --json      # for CI
```

Exit `0` go, `1` no-go, `2` could not run.

Write one profile per customer environment. Run it during scoping, on day one,
and before every promotion. The diff between two runs is usually a better status
update than anything you would write by hand.

## Related

- [gpu-truth](https://github.com/prashanthnakka23/gpu-truth) — alerting on GPU
  metrics that report healthy while the hardware sits idle
- [rag-platform](https://github.com/prashanthnakka23/rag-platform) — a RAG
  service instrumented for retrieval quality rather than uptime

Same argument in all three: the signal everyone watches cannot tell working from
broken, so build the one that can.

## License

MIT
