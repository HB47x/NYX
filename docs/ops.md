# Operations

## First run

    pip install -r server/requirements.txt
    python server/bcn_server.py --bootstrap admin:'<8+ chars>'

The first login with no operators present creates the admin. Subsequent
operators are made in the Operators window, with a role (`viewer`, `operator`,
`admin`) and per-company grants.

`viewer` reads only. `operator` can send commands and build. `admin` manages
companies and operators.

## Certificates

Each company gets its own CA and leaf under `certs/<tenant>/`. Trust the CA on
that company's targets before deploying:

    certutil -addstore -f Root certs/<tenant>/ca.crt

Do not commit `certs/`. The CA private keys are in there in cleartext.

## Building

    make templates

That builds both arches, asserts the `.bnc`/`.bnd` sections survived, stages
`dist/`, and registers all four templates.

Templates must come from a binary that already contains the slots. A binary
built before the slots existed will be rejected by `--init-template` with
`slot ... missing`.

Builds land in `artifacts/<tenant>/`. Each row records profile, engine, size,
SHA-256 and architecture.

## Tenants

Per company: name, zone, transport, `max_body`, `queue_cap`.

Changing the zone reissues the cert. The old context is dropped and clients on
the old zone stop resolving.

`rotate PSK with this build` gives one artifact a fresh PSK and updates the
tenant. Everything built earlier still uses the old PSK and goes dark, so build
all live artifacts in the same pass or rotate deliberately.

## Transport

`tls` is the default and the only one with delivery guarantees. `dns` is for
egress that only allows 53. `both` tries TLS and falls back to DNS, with
independent replay floors so a fallback can't replay a TLS reply.

DNS needs the zone delegated to the listener on UDP/53, or the resolver pointed
at it directly.

## Turbo

`--turbo` sends a single space as a keepalive when nothing is queued and the
agent was seen in the last 180s. Costs a request per idle cycle, buys sub-second
command pickup. After a command the loop runs six fast cycles before returning
to the sleep base.

## Sleep

`sleep <n>` sets the base interval for that agent, minimum 5s. Actual wait is
`n` plus 0–50% jitter, and the implant re-checks the real elapsed `rdtsc` and
tops up if the sleep was cut short.

## Recovering a build

    python server/bcn_server.py --sample artifacts/<tenant>/<file>.exe

Prints the PSK and zone. Only works on a build that has been through `regen` at
least once — the slots are magic-only until then.

## Troubleshooting

| symptom | cause |
|---------|-------|
| `oversized` in the log | body above the tenant `max_body` |
| `reject <aid>` repeatedly | PSK mismatch, usually a rotated tenant vs an old build |
| agent registers, no commands land | `queue_cap` reached, or the agent is busy with a transfer |
| DNS agent never registers | zone not delegated, or UDP/53 blocked |
| template rejected at init | built before the slots existed, or arch mismatch |
| no cert warning suppression | CA not trusted on the target |

## Housekeeping

`bcn.db` holds every PSK. Back it up, or lose every deployed build's ability to
re-register. SQLite, so copy it with the server stopped.

Audit rows are append-only and unbounded. Prune `audit` on whatever schedule
your retention needs.

Artifacts accumulate. They are cheap but not free, and a build with a leaked PSK
is only identifiable by hash after the fact.