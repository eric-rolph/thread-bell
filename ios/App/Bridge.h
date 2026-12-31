#pragma once

/// Processes a JSON payload (`{ state, settings, snapshot, now }`) through the shared Rust core.
/// Free the returned pointer with `thread_bell_free`.
char *thread_bell_process(const char *input);
void thread_bell_free(char *text);
