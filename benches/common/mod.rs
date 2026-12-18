use std::collections::BTreeMap;
use std::hint::black_box;
use std::time::{Duration, Instant};

/// Deterministic SplitMix64 generator matching the repository's differential test suite.
pub struct SplitMix64(u64);

impl SplitMix64 {
    pub const fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn fill_bytes(&mut self, dst: &mut [u8]) {
        let (chunks, rem) = dst.as_chunks_mut::<8>();
        for chunk in chunks {
            *chunk = self.next_u64().to_le_bytes();
        }
        if !rem.is_empty() {
            let tail = self.next_u64().to_le_bytes();
            rem.copy_from_slice(&tail[..rem.len()]);
        }
    }

    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut buf = vec![0u8; len];
        self.fill_bytes(&mut buf);
        buf
    }
}

#[derive(Clone, Debug)]
pub struct BenchConfig {
    pub list_only: bool,
    pub exact: bool,
    pub warmup_ms: u64,
    pub time_ms: u64,
    pub samples: usize,
    pub filters: Vec<String>,
}

impl Default for BenchConfig {
    fn default() -> Self {
        Self {
            list_only: false,
            exact: false,
            warmup_ms: 15,
            time_ms: 55,
            samples: 11,
            filters: Vec::new(),
        }
    }
}

impl BenchConfig {
    pub fn from_args(suite_name: &str) -> Self {
        let mut cfg = Self::default();
        let mut args = std::env::args().skip(1);
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--bench" | "--nocapture" | "--quiet" | "--show-output" => {}
                "--list" => cfg.list_only = true,
                "--exact" => cfg.exact = true,
                "--quick" => {
                    cfg.warmup_ms = 3;
                    cfg.time_ms = 10;
                    cfg.samples = 5;
                }
                "--warmup-ms" => {
                    let val = args.next().expect("missing value for --warmup-ms");
                    cfg.warmup_ms = val.parse().expect("invalid --warmup-ms integer");
                }
                "--time-ms" => {
                    let val = args.next().expect("missing value for --time-ms");
                    cfg.time_ms = val.parse::<u64>().expect("invalid --time-ms integer").max(1);
                }
                "--samples" => {
                    let val = args.next().expect("missing value for --samples");
                    cfg.samples = val
                        .parse::<usize>()
                        .expect("invalid --samples integer")
                        .max(1);
                }
                "-h" | "--help" => {
                    print_help(suite_name);
                    std::process::exit(0);
                }
                _ if arg.starts_with("--color") || arg.starts_with("--format") => {
                    if !arg.contains('=') {
                        let _ = args.next();
                    }
                }
                _ if arg.starts_with('-') => {
                    eprintln!("Unknown option `{arg}`. Pass `--help` for usage.");
                    std::process::exit(2);
                }
                _ => cfg.filters.push(arg),
            }
        }
        cfg
    }

    pub fn matches(&self, full_name: &str) -> bool {
        if self.filters.is_empty() {
            return true;
        }
        if self.exact {
            self.filters.iter().any(|f| f == full_name)
        } else {
            let hay = full_name.to_ascii_lowercase();
            self.filters
                .iter()
                .any(|f| hay.contains(&f.to_ascii_lowercase()))
        }
    }
}

fn print_help(suite_name: &str) {
    println!(
        "cypherhash benchmark suite: {suite_name}\n\
         \n\
         USAGE:\n\
         \tcargo bench --bench {suite_name} -- [OPTIONS] [FILTER...]\n\
         \n\
         OPTIONS:\n\
         \t--list              List all benchmark names and exit\n\
         \t--quick             Fast smoke run (10 ms/case, 5 samples)\n\
         \t--exact             Match filter strings exactly\n\
         \t--warmup-ms <N>     Warmup duration per case in ms (default: 15)\n\
         \t--time-ms <N>       Measurement target per case in ms (default: 55)\n\
         \t--samples <N>       Number of timed samples per case (default: 11)\n\
         \t-h, --help          Show this help message"
    );
}

#[derive(Clone, Debug)]
pub struct Measurement {
    pub crate_tag: &'static str,
    pub label: String,
    pub median_ns: f64,
    pub min_ns: f64,
    pub mad_pct: f64,
}

pub struct Runner {
    pub config: BenchConfig,
    summary_ratios: BTreeMap<&'static str, Vec<f64>>,
    total_run: usize,
}

impl Runner {
    pub fn new(suite_name: &str, subtitle: &str) -> Self {
        let config = BenchConfig::from_args(suite_name);
        if !config.list_only {
            println!("================================================================================");
            println!(
                "cypherhash v{} | {} | {}/{}",
                env!("CARGO_PKG_VERSION"),
                suite_name,
                std::env::consts::ARCH,
                std::env::consts::OS
            );
            println!("{subtitle}");
            println!(
                "config: warmup={} ms, target={} ms/case, samples={}",
                config.warmup_ms, config.time_ms, config.samples
            );
            println!("================================================================================");
        }
        Self {
            config,
            summary_ratios: BTreeMap::new(),
            total_run: 0,
        }
    }

    pub fn group(&mut self, title: &str, bytes_per_op: usize, f: impl FnOnce(&mut Group<'_>)) {
        let mut group = Group {
            title,
            config: &self.config,
            results: Vec::new(),
        };
        f(&mut group);

        if self.config.list_only || group.results.is_empty() {
            return;
        }

        self.total_run += group.results.len();
        print_group_table(title, bytes_per_op, &group.results);

        let Some(baseline) = group.results.iter().find(|r| r.crate_tag == "cypherhash") else {
            return;
        };
        let baseline_ns = baseline.median_ns;
        for row in &group.results {
            // Skip cypherhash itself in crate-vs-crate summary.
            if row.crate_tag == "cypherhash" {
                continue;
            }
            // Ratio > 1.0 means `cypherhash` baseline is faster than the external crate.
            let speedup = row.median_ns / baseline_ns;
            self.summary_ratios
                .entry(row.crate_tag)
                .or_default()
                .push(speedup);
        }
    }

    pub fn finish(self) {
        if self.config.list_only || self.total_run == 0 {
            return;
        }
        if self.summary_ratios.is_empty() {
            return;
        }

        println!();
        println!("----------------------------------------------------------------------------------------------------------");
        println!("Summary (cypherhash baseline vs external dev crates across matched cases)");
        println!(
            "{:<40} {:>7} {:>14} {:>12} {:>12}",
            "Algorithm | External Crate / Variant", "Cases", "Geomean", "Min Ratio", "Max Ratio"
        );
        println!(
            "{:-<40} {:-<7} {:-<14} {:-<12} {:-<12}",
            "", "", "", "", ""
        );
        for (tag, ratios) in &self.summary_ratios {
            let log_sum: f64 = ratios.iter().map(|r| r.ln()).sum();
            let geomean = (log_sum / ratios.len() as f64).exp();
            let min_r = ratios.iter().copied().fold(f64::INFINITY, f64::min);
            let max_r = ratios.iter().copied().fold(0.0_f64, f64::max);
            println!(
                "{:<40} {:>7} {:>14} {:>11.2}x {:>11.2}x",
                tag,
                ratios.len(),
                format_speedup_summary(geomean),
                min_r,
                max_r
            );
        }
        println!("(Ratio > 1.00x indicates cypherhash baseline is faster; < 1.00x indicates external crate is faster.)");
        println!("----------------------------------------------------------------------------------------------------------");
    }
}

pub struct Group<'a> {
    title: &'a str,
    config: &'a BenchConfig,
    results: Vec<Measurement>,
}

impl<'a> Group<'a> {
    pub fn bench<R>(
        &mut self,
        crate_tag: &'static str,
        label: impl Into<String>,
        mut f: impl FnMut() -> R,
    ) {
        let label = label.into();
        let full_name = format!("{} :: {}", self.title, label);
        if !self.config.matches(&full_name) {
            return;
        }
        if self.config.list_only {
            println!("{full_name}: benchmark");
            return;
        }

        // Execute once upfront as a sanity check and prime lazy initialization.
        black_box(f());

        let m = measure(crate_tag, label, self.config, &mut f);
        self.results.push(m);
    }
}

fn measure<R>(
    crate_tag: &'static str,
    label: String,
    config: &BenchConfig,
    f: &mut impl FnMut() -> R,
) -> Measurement {
    let warmup_dur = Duration::from_millis(config.warmup_ms);
    let warmup_start = Instant::now();
    let mut warmup_iters: u64 = 0;
    let mut est_iter_ns: f64 = 0.0;

    // Warm up while estimating single-iteration latency.
    let mut batch: u64 = 1;
    loop {
        let t0 = Instant::now();
        for _ in 0..batch {
            black_box(f());
        }
        let elapsed = t0.elapsed();
        warmup_iters += batch;
        let elapsed_ns = elapsed.as_nanos() as f64;
        if elapsed_ns >= 200_000.0 {
            est_iter_ns = elapsed_ns / batch as f64;
        }
        if warmup_start.elapsed() >= warmup_dur && warmup_iters >= 4 {
            if est_iter_ns <= 0.0 {
                est_iter_ns =
                    (warmup_start.elapsed().as_nanos() as f64 / warmup_iters as f64).max(1.0);
            }
            break;
        }
        if elapsed < Duration::from_micros(200) && batch < (1 << 20) {
            batch *= 2;
        }
    }

    // Calibrate batch iterations so each sample runs >= ~2 ms (or target_sample_ns),
    // reducing clock tick quantization error on macOS ARM64 (24 MHz timer) well below 0.05%.
    let total_target_ns = (config.time_ms as f64) * 1_000_000.0;
    let sample_target_ns = (total_target_ns / config.samples as f64).max(2_000_000.0);
    let iters_per_sample = ((sample_target_ns / est_iter_ns.max(0.5)).ceil() as u64).max(1);

    // Cap single huge operations so 1 MiB slow runs do not exceed reasonable wall time.
    let iters_per_sample = if est_iter_ns > 5_000_000.0 {
        1
    } else {
        iters_per_sample
    };

    let mut samples_ns = Vec::with_capacity(config.samples);
    for _ in 0..config.samples {
        let t0 = Instant::now();
        for _ in 0..iters_per_sample {
            black_box(f());
        }
        let elapsed_ns = t0.elapsed().as_nanos() as f64;
        samples_ns.push(elapsed_ns / iters_per_sample as f64);
    }

    samples_ns.sort_by(|a, b| a.total_cmp(b));
    let median_ns = samples_ns[samples_ns.len() / 2];
    let min_ns = samples_ns[0];

    let mut deviations: Vec<f64> = samples_ns.iter().map(|&x| (x - median_ns).abs()).collect();
    deviations.sort_by(|a, b| a.total_cmp(b));
    let mad_ns = deviations[deviations.len() / 2];
    let mad_pct = if median_ns > 0.0 {
        (mad_ns / median_ns) * 100.0
    } else {
        0.0
    };

    Measurement {
        crate_tag,
        label,
        median_ns,
        min_ns,
        mad_pct,
    }
}

fn print_group_table(title: &str, bytes_per_op: usize, rows: &[Measurement]) {
    let label_width = rows.iter().map(|r| r.label.len()).max().unwrap_or(40).max(48);
    println!();
    println!("=== {title} ===");
    println!(
        "{:<width$} {:>12} {:>8} {:>12} {:>14} {:>16}",
        "Implementation", "Median", "±MAD", "Min", "Throughput", "vs Baseline",
        width = label_width
    );
    println!(
        "{:-<width$} {:-<12} {:-<8} {:-<12} {:-<14} {:-<16}",
        "", "", "", "", "", "",
        width = label_width
    );

    let baseline_ns = rows[0].median_ns;
    for (idx, row) in rows.iter().enumerate() {
        let rel = if idx == 0 {
            "baseline".to_owned()
        } else {
            format_relative(row.median_ns, baseline_ns)
        };
        let tput = format_throughput(row.median_ns, bytes_per_op);
        println!(
            "{:<width$} {:>12} {:>7.1}% {:>12} {:>14} {:>16}",
            row.label,
            format_duration(row.median_ns),
            row.mad_pct,
            format_duration(row.min_ns),
            tput,
            rel,
            width = label_width
        );
    }
}

fn format_duration(ns: f64) -> String {
    if ns < 1_000.0 {
        format!("{ns:.2} ns")
    } else if ns < 1_000_000.0 {
        format!("{:.2} µs", ns / 1_000.0)
    } else if ns < 1_000_000_000.0 {
        format!("{:.2} ms", ns / 1_000_000.0)
    } else {
        format!("{:.3} s", ns / 1_000_000_000.0)
    }
}

fn format_throughput(ns: f64, bytes_per_op: usize) -> String {
    if ns <= 0.0 {
        return "-".to_owned();
    }
    let secs = ns * 1e-9;
    if bytes_per_op > 0 {
        let mib_per_s = (bytes_per_op as f64) / secs / (1024.0 * 1024.0);
        if mib_per_s >= 1024.0 {
            format!("{:.2} GiB/s", mib_per_s / 1024.0)
        } else {
            format!("{mib_per_s:.2} MiB/s")
        }
    } else {
        let ops = 1.0 / secs;
        if ops >= 1_000_000.0 {
            format!("{:.2} M ops/s", ops / 1_000_000.0)
        } else if ops >= 1_000.0 {
            format!("{:.2} K ops/s", ops / 1_000.0)
        } else {
            format!("{ops:.1} ops/s")
        }
    }
}

fn format_relative(ns: f64, baseline_ns: f64) -> String {
    if baseline_ns <= 0.0 || ns <= 0.0 {
        return "-".to_owned();
    }
    let ratio = ns / baseline_ns;
    if (ratio - 1.0).abs() < 0.005 {
        "1.00x (tie)".to_owned()
    } else if ratio > 1.0 {
        format!("{ratio:.2}x slower")
    } else {
        format!("{:.2}x faster", 1.0 / ratio)
    }
}

fn format_speedup_summary(geomean: f64) -> String {
    if (geomean - 1.0).abs() < 0.005 {
        "1.00x (tie)".to_owned()
    } else if geomean > 1.0 {
        format!("{geomean:.2}x faster")
    } else {
        format!("{:.2}x slower", 1.0 / geomean)
    }
}

pub fn format_size(bytes: usize) -> String {
    if bytes == 0 {
        "0 B".to_owned()
    } else if bytes >= 1024 * 1024 && bytes.is_multiple_of(1024 * 1024) {
        format!("{} MiB", bytes / (1024 * 1024))
    } else if bytes >= 1024 && bytes.is_multiple_of(1024) {
        format!("{} KiB", bytes / 1024)
    } else {
        format!("{bytes} B")
    }
}
