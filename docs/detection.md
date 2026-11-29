# Detection and evidence

## Query labels and tunnel alerts

| Default | Value |
| --- | --- |
| Long full name marker | At least 60 characters |
| Unusual label | At least 20 characters and Shannon entropy of at least 3.5 bits per character |
| Short window | 60 seconds and at least 5 distinct suspicious names |
| Long window | 600 seconds and at least 12 distinct suspicious names |
| Suspicious share in either window | At least 50% |
| Alert cooldown per group | 600 seconds |

The detector groups queries by client and registered domain. If it cannot identify a registered domain, it groups by client and DNS server. A long full name or one ML vote can mark a query for review. A query counts toward the rolling rule when it has an unusual label or gets at least two ML votes. When a qualifying query arrives, the detector checks the short window first, then the long window. The cooldown limits new alerts while the feed can still show ongoing activity.

The evidence includes query count, unique-name ratio, query-type diversity, query rate, mean label entropy, interarrival variation, and mean packet size when available. Those fields provide context for investigating an alert.

## Separate subdomain observer

The observer groups by client and registered domain and keeps up to 24 hours of recent history, subject to its state limits. It checks for a minimum of 12 new names in a minute or 30 in an hour. At least 75% of the distinct names in the current window must be new.

The observer starts with those minimums. Once it has six eligible completed windows, it uses the 90th percentile of their new-name counts as a reference. The threshold is the higher of the initial minimum and twice that reference plus one. Windows that generated observations are left out of the baseline. Observations have a one-hour cooldown per group and do not change the detector's verdict.

## DNS reply evidence and logs

The correlator matches on client, server, both UDP ports, DNS transaction ID, query name, and query type. Pending requests expire after 30 seconds by default. A match adds the DNS response code, answer count, and time between the captured request and reply. The dashboard shows that evidence on associated query, alert, and observation rows when available.

Logs are optional. If a finding already has a JSON Lines entry when its reply arrives, the corresponding log receives a separate `correlated_response` record. Match it to the finding by `query_id` within that dashboard run. CSV and Windows DNS Client event inputs provide query-only records.

See [model setup](model-artifacts.md) for model training and [evaluation](evaluation.md) to compare the detection paths on labeled captures.
