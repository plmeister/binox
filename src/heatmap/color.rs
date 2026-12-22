//! Colour ramps, Shannon entropy and per-byte region classification.

use crate::binary::Section;

/// Shannon entropy of `bytes` in bits per byte (0..=8).
pub fn shannon_entropy(bytes: &[u8]) -> f32 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &byte in bytes {
        counts[byte as usize] += 1;
    }
    let len = bytes.len() as f32;
    let mut entropy = 0.0f32;
    for count in counts {
        if count == 0 {
            continue;
        }
        let p = count as f32 / len;
        entropy -= p * p.log2();
    }
    entropy
}

/// Heat colour ramp for normalized values `0.0..=1.0`.
pub fn heat_color(t: f32) -> [u8; 3] {
    const STOPS: [(f32, [u8; 3]); 5] = [
        (0.0, [10, 12, 24]),
        (0.25, [30, 70, 160]),
        (0.5, [20, 170, 150]),
        (0.75, [240, 200, 40]),
        (1.0, [255, 255, 240]),
    ];
    let t = t.clamp(0.0, 1.0);
    for pair in STOPS.windows(2) {
        let (t0, c0) = pair[0];
        let (t1, c1) = pair[1];
        if t <= t1 {
            let f = if (t1 - t0).abs() < f32::EPSILON {
                0.0
            } else {
                (t - t0) / (t1 - t0)
            };
            return [
                lerp(c0[0], c1[0], f),
                lerp(c0[1], c1[1], f),
                lerp(c0[2], c1[2], f),
            ];
        }
    }
    STOPS[STOPS.len() - 1].1
}

fn lerp(a: u8, b: u8, f: f32) -> u8 {
    (a as f32 + (b as f32 - a as f32) * f).round().clamp(0.0, 255.0) as u8
}

/// 16-colour hue palette used for the high nibble; index 0..15.
pub fn nibble_palette(hi: u8) -> [f32; 3] {
    let hue = (hi as f32) * 22.5 / 60.0; // 0..360 deg in six sectors
    let sector = hue.floor() as i32;
    let f = hue - sector as f32;
    let (r, g, b) = match sector.rem_euclid(6) {
        0 => (1.0, f, 0.0),
        1 => (1.0 - f, 1.0, 0.0),
        2 => (0.0, 1.0, f),
        3 => (0.0, 1.0 - f, 1.0),
        4 => (f, 0.0, 1.0),
        _ => (1.0, 0.0, 1.0 - f),
    };
    [r, g, b]
}

/// Per-byte region classes used by the Regions map mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RegionClass {
    Unknown = 0,
    Code = 1,
    Data = 2,
    Strings = 3,
}

impl RegionClass {
    pub fn color(self) -> [u8; 3] {
        match self {
            RegionClass::Unknown => [36, 40, 48],
            RegionClass::Code => [64, 130, 240],
            RegionClass::Data => [56, 176, 110],
            RegionClass::Strings => [236, 172, 58],
        }
    }

    #[allow(dead_code)]
    pub fn label(self) -> &'static str {
        match self {
            RegionClass::Unknown => "unknown",
            RegionClass::Code => "code",
            RegionClass::Data => "data",
            RegionClass::Strings => "strings",
        }
    }
}

/// Build a per-byte region map for a slice starting at `base_offset`.
/// Printable runs (4+ bytes) count as strings unless they sit in code; ELF/PE
/// sections mark code and data ranges.
pub fn region_map(slice: &[u8], base_offset: u64, sections: &[Section]) -> Vec<u8> {
    let mut regions = vec![RegionClass::Unknown as u8; slice.len()];
    let mut mark = |start: u64, end: u64, class: RegionClass| {
        let lo = start.saturating_sub(base_offset);
        let hi = end.saturating_sub(base_offset).min(slice.len() as u64);
        if lo < hi {
            for byte in &mut regions[lo as usize..hi as usize] {
                if *byte != RegionClass::Code as u8 || class == RegionClass::Code {
                    *byte = class as u8;
                }
            }
        }
    };
    for section in sections {
        if section.size == 0 {
            continue;
        }
        let class = if section.executable {
            RegionClass::Code
        } else {
            RegionClass::Data
        };
        mark(
            section.offset,
            section.offset.saturating_add(section.size),
            class,
        );
    }
    // String runs: printable ASCII or UTF-16 runs, minimum 4 characters.
    let limit = slice.len();
    let mut i = 0usize;
    while i < limit {
        if (0x20..=0x7E).contains(&slice[i]) {
            let start = i;
            while i < limit && (0x20..=0x7E).contains(&slice[i]) {
                i += 1;
            }
            if i - start >= 4 {
                mark(
                    base_offset + start as u64,
                    base_offset + i as u64,
                    RegionClass::Strings,
                );
            }
        } else if i + 2 <= limit
            && (slice[i] == 0 && (0x20..=0x7E).contains(&slice[i + 1])
                || (0x20..=0x7E).contains(&slice[i]) && slice[i + 1] == 0)
        {
            let le = slice[i + 1] == 0 && slice[i] != 0;
            let mut run = 0;
            let start = i;
            while i + 2 <= limit {
                let printable = if le {
                    slice[i + 1] == 0 && (0x20..=0x7E).contains(&slice[i])
                } else {
                    slice[i] == 0 && (0x20..=0x7E).contains(&slice[i + 1])
                };
                if !printable {
                    break;
                }
                run += 1;
                i += 2;
            }
            if run >= 4 {
                mark(
                    base_offset + start as u64,
                    base_offset + i as u64,
                    RegionClass::Strings,
                );
            }
        } else {
            i += 1;
        }
    }
    regions
}
