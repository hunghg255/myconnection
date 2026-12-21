//! Stack sizes for the app's threads. Windows commits a thread's whole stack,
//! so small ones keep each tab cheap there. glibc puts a thread's static TLS on
//! its stack, and std.Thread's signal stack alone is 256 KB of it in safe
//! builds: a smaller stack fails `pthread_create` with EINVAL (an unreachable
//! panic), so elsewhere a thread gets at least 1 MB.
const builtin = @import("builtin");

pub fn stack(windows_size: usize) usize {
    return if (builtin.os.tag == .windows) windows_size else @max(windows_size, 1 << 20);
}
