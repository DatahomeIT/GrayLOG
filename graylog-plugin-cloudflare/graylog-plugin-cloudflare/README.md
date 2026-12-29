# Graylog Cloudflare API Input

A Graylog input plugin that polls the Cloudflare GraphQL Analytics API and ingests HTTP traffic, security (firewall) events and DNS analytics. Designed to work within the Free plan.

This is an independent project, not affiliated with or endorsed by Cloudflare or Graylog.

## Features

- Reads the dataset limits of your plan from Cloudflare and adapts to them
- Paginates large results and falls back to simpler queries when a field is not available
- One input per zone; inputs using the same token share the query quota
- Backs off when Cloudflare reports a rate limit

## Requirements

- Graylog 7.1.9 or newer
- JDK 21 (only for building)
- A Cloudflare API token with **Zone > Analytics > Read** for each monitored zone

## Build

```bash
GRAYLOG_JAR=/usr/share/graylog-server/graylog.jar ./build.sh
```

## Install

1. Remove any older version of this plugin from the Graylog plugin directory.
2. Copy `build/graylog-plugin-cloudflare-*.jar` there (usually `/usr/share/graylog-server/plugin/`).
3. Restart Graylog.
4. Go to **System > Inputs**, launch a **Cloudflare API** input and enter the token and Zone ID.

Set **Graylog source** to the domain name so zones are easy to tell apart. In a multi-node cluster, do not start the input as *Global*, or every node will ingest the same data.

## Main fields

| Field | Meaning |
|---|---|
| `cf_event_type` | `http_request`, `http_aggregate`, `security_event`, `dns_query` |
| `cf_request_count` | Requests represented by an aggregate message (use `sum()`, not `count()`) |
| `cf_hostname`, `cf_path`, `cf_method`, `cf_status` | Request details |
| `cf_client_ip`, `cf_country`, `cf_user_agent` | Client details |
| `cf_security_action`, `cf_rule_id` | Firewall decision |

Which datasets and fields you receive depends on your Cloudflare plan.

## Limitations

- Cloudflare analytics data may be sampled. Do not use it for billing or as a complete audit log.
- The read position is kept in memory. After a restart the input reads the **Initial lookback** period again, which can create duplicates.

## Privacy and security

Events contain client IP addresses and user agents, which may be personal data. Set retention and access rights in Graylog accordingly. Never commit API tokens, Zone IDs or exported log data to this repository.

## License

[MIT](LICENSE)
