# Integration Tests

Purpose:
Verify that kernel events reach the C++ user-space pipeline.

Filesystem test:
Open a known temporary file and verify its event reaches
the collector and decoder.

Network test:
Attempt a local TCP connection and verify the network
event reaches the collector and decoder.

Pass condition:
Expected event types and key fields appear end-to-end.
