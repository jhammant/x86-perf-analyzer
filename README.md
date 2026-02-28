# x86-perf-analyzer

Profile and optimize hot loops on x86 (Intel and AMD). Identifies decode bottlenecks, uOP cache (DSB/OpCache) misses, branch mispredictions, and stall cycles. Suggests architecture-specific optimizations.

Companion to [arm-perf-analyzer](https://github.com/jhammant/arm-perf-analyzer) for ARM/Graviton/Apple Silicon.

## What It Measures

### Intel
- **Decoded Stream Buffer (DSB)** hit rate — are your loops fitting in the uOP cache?
- **DSB→MITE switches** — each switch costs ~5 cycles
- **TopDown methodology** — frontend-bound vs backend-bound vs retiring vs bad speculation
- **Loop fission detection** — identifies loops too large for the DSB

### AMD
- **OpCache** hit/miss tracking
- **Micro-op queue** utilization
- **Frontend/backend stall breakdown

### Both
- IPC (Instructions Per Cycle) vs theoretical max
- Branch misprediction rate and penalty analysis
- Cache hierarchy analysis (L1I, L1D, L2, LLC)
- Macro-op fusion detection

## Quick Start

```bash
# Profile a binary
./analyze-x86.sh ./my-program --args "input.txt"

# Profile a specific function
./analyze-x86.sh ./my-program --function hot_loop

# Cross-platform fusion analysis
node fusion-check.js path/to/binary
```

## Requirements

- Linux with `perf` installed (`linux-tools-generic`)
- Intel or AMD x86_64 CPU
- `perf_event_paranoid <= 1` (or run as root)

## Files

- `analyze-x86.sh` — Main profiling script (collects PMU counters)
- `analyzer-x86.js` — Analysis engine (Intel DSB + AMD OpCache + TopDown)
- `fusion-check.js` — Cross-platform macro-op fusion analyzer (works on ARM too)

## Example Output

```
═══════════════════════════════════════════════════════════
  x86 Performance Analyzer
  Binary: my-program
  CPU: Intel Core i7-13700K (Raptor Lake)
═══════════════════════════════════════════════════════════

IPC:              2.31 (48% of theoretical 4.8 max)
DSB hit rate:     87.3% ← 12.7% falling back to decoder
DSB→MITE switches: 1,247/sec ← ~6,235 wasted cycles/sec
Frontend stalls:  18.2%
Backend stalls:   12.4%
Branch miss rate: 1.3%

Issues:
🔴 [DSB] 12.7% DSB miss rate — loops too large for uOP cache
🟡 [Frontend] 18.2% frontend stalls — decoder thrashing

Recommendations:
- Loop fission: split large loops to fit in 4K uOP DSB
- Check NOP padding alignment (compiler should handle this)
- Consider -funroll-loops with care (can overflow DSB)
```

## See Also

- [arm-perf-analyzer](https://github.com/jhammant/arm-perf-analyzer) — ARM (Graviton, Ampere, Apple Silicon)
- Laurie Kirk's post on [x86 uOP cache and loop fission](https://www.linkedin.com/feed/) — inspiration for this tool
