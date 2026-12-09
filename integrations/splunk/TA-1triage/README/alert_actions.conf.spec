[1triage]
param.triage_base_url = <string>
* Base URL for 1triage, or the full /v1/ingest/splunk endpoint.

param.bearer_token = <string>
* Optional bearer token value. Prefer bearer_token_file for production so the
* token is not copied into every saved search.

param.bearer_token_file = <string>
* Path to a file containing only the bearer token. The file should be readable
* only by the Splunk service account.

param.max_events = <integer>
* Maximum number of result rows posted for one alert invocation.

param.timeout_seconds = <number>
* HTTP timeout in seconds.

param.retries = <integer>
* Retry count for HTTP 429 and 5xx responses.

param.verify_tls = <boolean>
* Whether to verify TLS certificates. Disable only in disposable labs.

param.ca_bundle = <string>
* Optional path to a private CA bundle.
