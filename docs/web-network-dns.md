# DNS in the central Web console

Open a central network and select **DNS**. Enable Magic DNS, optionally set the
node domain suffix, then add zones and records or import a hosts-style list:

```text
192.0.2.10 nas.example.test files.example.test
2001:db8::10 ipv6.example.test
```

The importer supports multiple hostnames per address, comments beginning with
`#`, IPv4, IPv6, and repeated imports without adding identical records. An invalid
line rejects the entire import and reports its line number. Importing edits the
draft; **Save and distribute** publishes it.

Each imported full hostname gets its own zone and an `@` record. This preserves
the original resolution of sibling names such as `www.example.test`. A manually
configured parent zone is authoritative: names missing inside that zone do not
fall back to public DNS. See [Magic DNS records](magic-dns-records.md) for record
types, relative names, RDATA syntax, and TTL rules.

The policy belongs to the network and is saved in the Web database. It supplies
the DNS domain and records while preserving members' other settings. A member
that explicitly disables Magic DNS in its advanced settings stays disabled,
including after the network policy is saved again. Only members that explicitly
enable Magic DNS use the network policy. An unset member option retains the
core's default off. Existing and future managed
members receive it through the normal
configuration reconciliation; offline members receive it on reconnection.
Unmanaged peers joining directly with a credential still need their own local
DNS configuration.

Disabling Magic DNS retains the editable records and sets Magic DNS off on all
managed members. **Restore individual member settings** removes the network
policy and restores the members' separately saved DNS settings. Legacy networks
without a policy keep their existing behavior.

Successful saving acknowledges the desired configuration, not successful DNS
publication on every device. Clients must support static DNS configuration, have
Magic DNS available, and have a route to the configured record addresses. The
existing capability checks and runtime DNS publication behavior are unchanged.

## API

All operations require a session belonging to the network owner:

- `GET /api/v1/networks/{network-id}/dns`: the policy, or `null` when unmanaged.
- `PUT /api/v1/networks/{network-id}/dns`: validate and save the entire policy.
- `DELETE /api/v1/networks/{network-id}/dns`: release the policy, returning `204`.

Example PUT body:

```json
{
  "enabled": true,
  "dns": {
    "domain": "mesh.test.",
    "zone": [{
      "origin": "nas.example.test.",
      "ttl": 60,
      "records": [{ "name": "@", "type": "A", "value": "192.0.2.10" }]
    }]
  }
}
```

Core's DNS compiler validates the entire candidate even when the network has no
members. Invalid updates leave the saved policy and member configurations intact.
The policy is stored transactionally with the network intent and survives Web
restarts. Concurrent saves follow the existing last-write behavior; this does
not add publication acknowledgements or a configuration revision precondition.

## Build and upgrade

Build the frontend and backend from the same revision:

```sh
pnpm install --frozen-lockfile
pnpm --dir easytier-web/frontend build
cargo build --locked --release -p easytier-web --features embed
```

Use the resulting `easytier-web` binary for the embedded console. Database
migration `m20261209_000011_network_dns` adds a nullable `networks.dns_config`
column. Existing network records and per-member settings are preserved. Keep a
database backup before upgrading; downgrading the schema removes network DNS
policies.
