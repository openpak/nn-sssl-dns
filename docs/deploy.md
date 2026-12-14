# Deploy: nn-sssl-dns

Nothing recorded yet.

## Process termination

Send `SIGTERM` or `SIGINT` and allow at least ten seconds before forcing a stop.
Close the configured DNS listeners on termination and bound the wait for connected clients.
Check the service logs before retrying interrupted writes.
