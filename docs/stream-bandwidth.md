# Screen stream data use

Measured 2026-12-16 with `tools\stream-bench.ps1 -Seconds 10` on Windows 11 (26H2), main monitor
2560x1440 at 100% scaling. Numbers are on-the-wire bytes (encrypted packets plus WebSocket header) after
the first full picture ("keyframe"). The "still desktop" had a browser dashboard and a launcher open, so
it is close to, but not exactly, idle.

## Desktop Duplication (normal path)

| Scenario | Smooth | Balanced (default) | HD |
|---|---|---|---|
| First full picture | 86 KB | 139 KB | 392 KB |
| Still desktop | 11 KB/s | 36 KB/s | 132 KB/s |
| Typing (8 chars/s) | 18 KB/s | 17 KB/s | 52 KB/s |
| Scrolling a page | 122 KB/s | 182 KB/s | 614 KB/s |
| Dragging a window | 150 KB/s | 178 KB/s | 361 KB/s |
| Video 640x360 @30fps | 145 KB/s | 189 KB/s | 545 KB/s |
| Full-screen game (worst case) | ~0.8 MB/s | ~1.0 MB/s | 8-9 MB/s |

## GDI fallback (`-Gdi`)

| Scenario | Smooth | Balanced | HD |
|---|---|---|---|
| Still desktop | 9 KB/s | 19 KB/s | 32 KB/s |
| Typing | 14 KB/s | 13 KB/s | 40 KB/s |
| Scrolling a page | 90 KB/s | 128 KB/s | 475 KB/s |
| Dragging a window | 98 KB/s | 117 KB/s | 239 KB/s |
| Video 640x360 @30fps | 90 KB/s | 129 KB/s | 351 KB/s |

GDI sends 20-40% less only because it manages fewer updates per second (12-14 vs 18-21), so motion is
less smooth. Rerun the bench after changes to capture, tiling or encoding.
