//! Heatmap model for the 2D Byte Map and Entropy Visualisation tabs.
//!
//! Pure computation over a byte slice: Shannon entropy, per-block pixel
//! aggregation, colour ramps and region classification. Both panels turn the
//! resulting `Heatmap` into a GPUI image.


/// Rendering mode of the 2D byte map.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapMode {
    /// Byte value mapped directly to brightness.
    Value,
    /// High nibble selects the hue, low nibble the intensity.
    Nibbles,
    /// Brightness by number of set bits (population count).
    Bits,
    /// Windowed Shannon entropy with a heat colour ramp.
    ///
    /// Not offered by the Byte Map: entropy has its own tab. It stays in the
    /// enum so both panels share the same heatmap builder.
    Entropy,
    /// Heuristic region type: code, data, strings or unknown.
    Regions,
}

impl MapMode {
    /// Modes selectable in the 2D Byte Map (entropy has a separate view).
    pub const ALL: [MapMode; 4] = [
        MapMode::Value,
        MapMode::Nibbles,
        MapMode::Bits,
        MapMode::Regions,
    ];

    pub fn label(self) -> &'static str {
        match self {
            MapMode::Value => "Byte value",
            MapMode::Nibbles => "Nibbles",
            MapMode::Bits => "Bit density",
            MapMode::Entropy => "Entropy",
            MapMode::Regions => "Regions",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            MapMode::Value => "Byte value -> brightness",
            MapMode::Nibbles => "High nibble -> colour, low nibble -> intensity",
            MapMode::Bits => "Brightness = number of set bits",
            MapMode::Entropy => "Shannon entropy per window",
            MapMode::Regions => "Code / data / strings / unknown",
        }
    }
}

/// Default width of generated heatmap images in pixels.
pub const IMAGE_WIDTH: usize = 512;
/// Maximum number of pixels in a heatmap (512 x 512).
pub const MAX_PIXELS: usize = IMAGE_WIDTH * 512;

mod color;
pub use color::{heat_color, nibble_palette, region_map, shannon_entropy, RegionClass};

/// Statistics produced alongside an entropy heatmap.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct EntropyStats {
    pub window: usize,
    pub min: f32,
    pub max: f32,
    pub mean: f32,
    pub units: usize,
}

/// Computed heatmap ready to be wrapped in an image.
#[derive(Clone, Debug)]
pub struct Heatmap {
    pub width: usize,
    pub height: usize,
    /// RGBA pixels (opaque).
    pub rgba: Vec<u8>,
    #[allow(dead_code)]
    pub mode: MapMode,
    /// Bytes covered by one pixel (entropy window, or block size).
    pub bytes_per_pixel: u64,
    /// Number of bytes represented by the image.
    pub covered: u64,
    pub total: u64,
    pub stats: Option<EntropyStats>,
    #[allow(dead_code)]
    pub regions: [u64; 4],
}

/// Build a heatmap from `slice` (file bytes starting at `base_offset`).
///
/// `total` is the full document length; when the slice is a truncated prefix
/// the panel reports that. `entropy_window` is only used by `MapMode::Entropy`.
pub fn build_heatmap(
    slice: &[u8],
    base_offset: u64,
    total: u64,
    mode: MapMode,
    entropy_window: usize,
    regions: Option<&[u8]>,
) -> Heatmap {
    if slice.is_empty() {
        return Heatmap {
            width: 0,
            height: 0,
            rgba: Vec::new(),
            mode,
            bytes_per_pixel: 0,
            covered: 0,
            total,
            stats: None,
            regions: [0; 4],
        };
    }
    match mode {
        MapMode::Entropy => build_entropy(slice, base_offset, total, entropy_window),
        _ => build_pixels(slice, base_offset, total, mode, regions),
    }
}

/// Choose a 2D grid layout for `pixels` cells. Wide files use a full-width
/// 512-column grid. Short images (e.g. entropy maps of small files) are laid
/// out closer to 2:1 so they remain legible when scaled to fit the panel.
fn grid_dimensions(pixels: usize) -> (usize, usize) {
    let mut width = pixels.min(IMAGE_WIDTH).max(1);
    let mut height = pixels.div_ceil(width);
    if pixels > IMAGE_WIDTH && height < 128 {
        let candidate = ((pixels as f64 * 2.0).sqrt().ceil() as usize).clamp(1, IMAGE_WIDTH);
        let candidate_height = pixels.div_ceil(candidate);
        if candidate_height > height {
            width = candidate;
            height = candidate_height;
        }
    }
    (width, height)
}

fn push_pixel(rgba: &mut Vec<u8>, rgb: [u8; 3]) {
    rgba.extend_from_slice(&[rgb[0], rgb[1], rgb[2], 255]);
}

/// Extend a partial final row with opaque black pixels so the buffer is a full
/// `width * height` RGBA image (required by the GPUI image frame).
fn pad_image(rgba: &mut Vec<u8>, width: usize, height: usize) {
    let full = width * height * 4;
    while rgba.len() < full {
        rgba.extend_from_slice(&[0, 0, 0, 255]);
    }
}

fn build_pixels(
    slice: &[u8],
    _base_offset: u64,
    total: u64,
    mode: MapMode,
    regions: Option<&[u8]>,
) -> Heatmap {
    let len = slice.len() as u64;
    let step = len.div_ceil(MAX_PIXELS as u64).max(1);
    let pixels = len.div_ceil(step) as usize;
    let (width, height) = grid_dimensions(pixels);
    let mut rgba = Vec::with_capacity(pixels * 4);
    let mut region_counts = [0u64; 4];
    for pixel in 0..pixels {
        let start = pixel as u64 * step;
        let end = ((pixel as u64 + 1) * step).min(len);
        let block = &slice[start as usize..end as usize];
        let rgb = match mode {
            MapMode::Value => {
                let sum: u64 = block.iter().map(|&b| b as u64).sum();
                let avg = (sum / block.len().max(1) as u64) as u8;
                [avg, avg, avg]
            }
            MapMode::Nibbles => {
                let mut acc = [0f32; 3];
                for &byte in block {
                    let hi = nibble_palette(byte >> 4);
                    let intensity = ((byte & 0x0F) as f32 + 1.0) / 16.0;
                    for channel in 0..3 {
                        acc[channel] += hi[channel] * intensity;
                    }
                }
                let n = block.len().max(1) as f32;
                [
                    (acc[0] / n * 255.0).round() as u8,
                    (acc[1] / n * 255.0).round() as u8,
                    (acc[2] / n * 255.0).round() as u8,
                ]
            }
            MapMode::Bits => {
                let sum: u64 = block.iter().map(|b| b.count_ones() as u64).sum();
                let avg = (sum as f32 / (block.len().max(1) as f32 * 8.0) * 255.0).round() as u8;
                [avg, avg, avg]
            }
            MapMode::Regions => {
                let mut counts = [0u32; 4];
                for (index, _) in block.iter().enumerate() {
                    let class = regions
                        .and_then(|map| map.get((start as usize + index).min(map.len().saturating_sub(1))).copied())
                        .unwrap_or(0)
                        .min(3);
                    counts[class as usize] += 1;
                }
                let dominant = counts
                    .iter()
                    .enumerate()
                    .max_by_key(|(_, count)| **count)
                    .map(|(ix, _)| ix)
                    .unwrap_or(0);
                let class = match dominant {
                    0 => RegionClass::Unknown,
                    1 => RegionClass::Code,
                    2 => RegionClass::Data,
                    _ => RegionClass::Strings,
                };
                for (ix, count) in counts.iter().enumerate() {
                    region_counts[ix] += *count as u64;
                }
                class.color()
            }
            MapMode::Entropy => unreachable!(),
        };
        push_pixel(&mut rgba, rgb);
    }
    pad_image(&mut rgba, width, height);
    let covered = (pixels as u64 * step).min(len);
    Heatmap {
        width,
        height,
        rgba,
        mode,
        bytes_per_pixel: step,
        covered,
        total,
        stats: None,
        regions: region_counts,
    }
}

fn build_entropy(slice: &[u8], base_offset: u64, total: u64, window: usize) -> Heatmap {
    let window = window.max(2);
    let units = slice.len() / window;
    if units == 0 {
        return Heatmap {
            width: 0,
            height: 0,
            rgba: Vec::new(),
            mode: MapMode::Entropy,
            bytes_per_pixel: window as u64,
            covered: 0,
            total,
            stats: Some(EntropyStats {
                window,
                min: 0.0,
                max: 0.0,
                mean: 0.0,
                units: 0,
            }),
            regions: [0; 4],
        };
    }
    let units_per_pixel = units.div_ceil(MAX_PIXELS).max(1);
    let pixels = units.div_ceil(units_per_pixel);
    let (width, height) = grid_dimensions(pixels);
    let mut rgba = Vec::with_capacity(pixels * 4);
    let mut min = f32::MAX;
    let mut max = f32::MIN;
    let mut sum = 0.0f32;
    let mut counted = 0usize;
    for pixel in 0..pixels {
        let first_unit = pixel * units_per_pixel;
        let last_unit = ((pixel + 1) * units_per_pixel).min(units);
        let mut acc = 0.0f32;
        let mut n = 0usize;
        for unit in first_unit..last_unit {
            let start = unit * window;
            let entropy = shannon_entropy(&slice[start..start + window]);
            min = min.min(entropy);
            max = max.max(entropy);
            sum += entropy;
            counted += 1;
            acc += entropy;
            n += 1;
        }
        let value = if n == 0 { 0.0 } else { acc / n as f32 };
        push_pixel(&mut rgba, heat_color(value / 8.0));
    }
    pad_image(&mut rgba, width, height);
    let covered = (units * window) as u64;
    let mean = if counted == 0 {
        0.0
    } else {
        sum / counted as f32
    };
    let _ = base_offset;
    Heatmap {
        width,
        height,
        rgba,
        mode: MapMode::Entropy,
        bytes_per_pixel: (units_per_pixel * window) as u64,
        covered,
        total,
        stats: Some(EntropyStats {
            window,
            min: if counted == 0 { 0.0 } else { min },
            max: if counted == 0 { 0.0 } else { max },
            mean,
            units,
        }),
        regions: [0; 4],
    }
}

#[cfg(test)]
mod tests;
