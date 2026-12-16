## Compatibility shim: the shared structured formatter lives in
## `tests/support/test_event_formatter.nim` and is used by both Native and WASI.
## Importing this module registers the formatter on the first import.

import ../support/test_event_formatter
export test_event_formatter
